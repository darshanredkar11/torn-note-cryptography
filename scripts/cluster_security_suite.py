#!/usr/bin/env python3
"""Live attack suite against a three-node torn-note-server cluster.

Build first: cd rust && cargo build --locked --release --bins --lib \
    -p torn-note-server -p torn-note-sdk-core -p torn-note-agent-guard
"""

import json
import pathlib
import statistics
import sys
import tempfile
import threading
import time
import urllib.parse

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import e2e_blackbox_suite as e2e  # noqa: E402

ADDRS = [f"127.0.0.1:{port}" for port in (18181, 18182, 18183)]
URLS = [f"http://{addr}" for addr in ADDRS]
AUD, CB = "https://orders.tornnote.local", "ab" * 32
JSON = {"Content-Type": "application/json"}
FORM = {"Content-Type": "application/x-www-form-urlencoded"}
RACE_ROUNDS = 40
TIMING_SAMPLES = 150


def post(url, path, body, headers):
    status, _, raw, ms = e2e.http_request("POST", url + path, body, headers)
    return status, json.loads(raw), ms


class Device:
    def __init__(self, sdk, name, url, max_k=512):
        self.sdk, self.batch = sdk, f"batch-{name}"
        enrolled = sdk.enroll_with_hw_gate(name.encode().hex().ljust(64, "0"), max_k=max_k)
        self.state = enrolled["state"]
        request = {
            "c0_hex": bytes(self.state["c0"]).hex(),
            "holder_pk_hex": enrolled["holder_pk_hex"],
            "holder_pq_pk_hex": enrolled["holder_pq_pk_hex"],
            "hw_gate_pk_hex": enrolled["hw_verifying_key_hex"],
            "max_k": max_k,
            "batch_id": self.batch,
        }
        admin = {**JSON, "Authorization": f"Bearer {e2e.ADMIN_TOKEN}"}
        for missing in ("holder_pq_pk_hex", "hw_gate_pk_hex"):
            partial = {k: v for k, v in request.items() if k != missing}
            assert post(url, "/admin/v1/enroll", json.dumps(partial).encode(), admin)[0] == 400
        status, self.creds, _ = post(url, "/admin/v1/enroll", json.dumps(request).encode(), admin)
        assert status == 200, self.creds

    def mint(self, url, advance=True, cert=None):
        challenge = json.dumps({"aud": AUD, "channel_binding": CB}).encode()
        nonce = post(url, "/v1/auth/challenge", challenge, JSON)[1]["nonce"]
        minted = self.sdk.mint_single_pass_vp(
            self.state,
            self.creds["delegation_vc_hex"],
            self.creds["batch_manifest_vc_hex"],
            self.batch,
            AUD,
            "/v1/oauth/token",
            nonce,
            CB,
            cert or self.creds["pq_enrollment_cert_hex"],
        )
        if advance:
            self.state = minted["updated_state"]
        return nonce, minted

    def body(self, nonce, minted, pq_proof="own"):
        return self.sdk.build_rfc8693_body(
            minted["authorization_vp_hex"],
            AUD,
            nonce,
            CB,
            "plonky3-blake3",
            minted["leaf_context"],
            minted["hw_epoch_token_hex"],
            minted["pq_proof_hex"] if pq_proof == "own" else pq_proof,
        )


def exchange(url, body):
    status, parsed, ms = post(url, "/v1/oauth/token", body, FORM)
    assert status == 200, "a refused login must still answer 200"
    return parsed["access_token"], ms


def introspect(url, token, secret=True):
    headers = {**FORM, **({"Authorization": f"Bearer {e2e.RP_SECRET}"} if secret else {})}
    return post(url, "/v1/oauth/introspect", urllib.parse.urlencode({"token": token}).encode(), headers)


def accepted(url, body):
    return introspect(url, exchange(url, body)[0])[1]["active"]


def race(jobs):
    """Run every job at the same instant and return their results."""
    gate, out = threading.Barrier(len(jobs)), [None] * len(jobs)

    def run(i, job):
        gate.wait()
        out[i] = job()

    threads = [threading.Thread(target=run, args=pair) for pair in enumerate(jobs)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return out


def main():
    sdk = e2e.SdkCoreBridge(e2e.find_sdk_shared_lib())
    procs = []
    with tempfile.TemporaryDirectory(prefix="torn-cluster-") as tmp_root:
        tmp = pathlib.Path(tmp_root)
        # Only one hardware key fits in the server config; it belongs to neither device below.
        unrelated = sdk.enroll_with_hw_gate("77" * 32)["hw_verifying_key_hex"]
        e2e.write_secrets_dir(tmp / "secrets", unrelated)

        def start(i):
            peers = ",".join(a for a in ADDRS if a != ADDRS[i])
            return e2e.spawn_server(ADDRS[i], tmp / "secrets", tmp / f"wal{i}", peers)

        try:
            procs = [start(i) for i in range(3)]
            for url, proc in zip(URLS, procs):
                e2e.wait_for_status(f"{url}/readyz", 200, proc=proc)

            phone, laptop = Device(sdk, "phone", URLS[0]), Device(sdk, "laptop", URLS[1])
            for device, url in ((phone, URLS[0]), (laptop, URLS[1]), (phone, URLS[2])):
                assert accepted(url, device.body(*device.mint(url)))
            e2e.log_step("CLUSTER-1", "Two devices log in through different nodes of one cluster")

            nonce, minted = phone.mint(URLS[0])
            for proof in (None, "00" * (len(minted["pq_proof_hex"]) // 2)):
                assert not accepted(URLS[0], phone.body(nonce, minted, proof))
                nonce, minted = phone.mint(URLS[0], advance=False)
            nonce, minted = phone.mint(URLS[0], cert=laptop.creds["pq_enrollment_cert_hex"])
            assert not accepted(URLS[0], phone.body(nonce, minted))
            e2e.log_step("CLUSTER-2", "Valid Ed25519 login refused with a missing, forged or borrowed ML-DSA proof")

            winners = []
            for i in range(RACE_ROUNDS):
                # Even rounds hit two nodes and leave the third to break the tie. Odd rounds hit all.
                nodes = URLS[:2] if i % 2 == 0 else URLS
                bodies = [(u, phone.body(*phone.mint(u, advance=False))) for u in nodes for _ in range(2)]
                # Also race byte-identical copies of the first login on the other nodes.
                bodies += [(u, bodies[0][1]) for u in nodes[1:]]
                tokens = race([lambda u=u, b=b: exchange(u, b)[0] for u, b in bodies])
                winners.append(sum(introspect(URLS[0], t)[1]["active"] for t in tokens))
                phone.mint(URLS[0])
            assert max(winners) <= 1, f"one note accepted {max(winners)} times"
            e2e.log_step(
                "CLUSTER-3",
                f"{RACE_ROUNDS} races, each spending one note 5 to 8 times at once: "
                f"{winners.count(1)} had one winner, {winners.count(0)} none, 0 had more",
            )

            url = URLS[0]
            personas = {"real": [], "fake": []}
            for _ in range(24):
                body = phone.body(*phone.mint(url))
                for kind in ("real", "fake"):  # the second exchange replays a spent note
                    token = exchange(url, body)[0]
                    assert introspect(url, token)[1]["active"] is (kind == "real")
                    answers = [introspect(url, token, secret=False)[1] for _ in range(3)]
                    assert introspect(url, token)[1]["active"] is (kind == "real")
                    shapes = {tuple((k, len(str(v))) for k, v in a.items()) for a in answers}
                    assert len(shapes) == 1, "a token's persona must be stable across probes"
                    personas[kind] += shapes
            # Personas are random per token, so both kinds must draw on the same varied set.
            assert min(len(set(p)) for p in personas.values()) >= 3, personas
            assert set(personas["real"]) & set(personas["fake"])
            assert len({tuple(k for k, _ in p) for ps in personas.values() for p in ps}) == 1
            e2e.log_step("CLUSTER-4", "Without the app secret, real and fake tokens get the same kinds of answer")

            real_ms, fake_ms = [], []
            for _ in range(TIMING_SAMPLES):
                good = phone.body(*phone.mint(url))
                real_ms.append(exchange(url, good)[1])
                fake_ms.append(exchange(url, good)[1])
            cut = statistics.median(real_ms + fake_ms)
            hits = sum(x > cut for x in real_ms) + sum(x <= cut for x in fake_ms)
            guess = max(hits, 2 * TIMING_SAMPLES - hits) / (2 * TIMING_SAMPLES)
            q = lambda v: f"p50={statistics.median(v):.2f} p95={sorted(v)[int(len(v) * 0.95)]:.2f} ms"
            print(f"            real {q(real_ms)} | refused {q(fake_ms)} | best threshold guess {guess:.0%}")
            assert abs(statistics.median(real_ms) - statistics.median(fake_ms)) < 0.5
            e2e.log_step("CLUSTER-5", "Real and refused logins take the same time")

            procs[2].kill()
            procs[2].wait()
            assert accepted(url, phone.body(*phone.mint(url)))
            missed = phone.mint(url, advance=False)
            assert accepted(url, phone.body(*missed))
            procs[1].kill()
            procs[1].wait()
            assert not accepted(url, laptop.body(*laptop.mint(url)))
            e2e.log_step("CLUSTER-6", "Logins survive one dead node of three and stop, safely, with two")

            procs[1], procs[2] = start(1), start(2)
            for u, proc in zip(URLS[1:], procs[1:]):
                e2e.wait_for_status(f"{u}/readyz", 200, proc=proc)
            for u in URLS:
                assert not accepted(u, phone.body(*phone.mint(u, advance=False)))
            phone.state = missed[1]["updated_state"]
            assert accepted(URLS[2], phone.body(*phone.mint(URLS[2])))
            e2e.log_step("CLUSTER-7", "Restarted nodes refuse a note spent while they were down")
        finally:
            for proc in procs:
                e2e.terminate_proc(proc)
    print("\nALL CLUSTER SECURITY TESTS PASSED")


if __name__ == "__main__":
    main()
