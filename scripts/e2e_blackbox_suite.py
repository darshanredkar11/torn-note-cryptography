#!/usr/bin/env python3
"""
Black-box multi-process E2E functional & security test suite for torn-note-cryptography.

Treats compiled release artifacts (`rust/target/release/torn-note-server` and
`rust/target/release/libtorn_note_sdk_core.*`) strictly as black boxes over real OS
processes, real TCP sockets, and real disk WAL directories with zero mocks.
"""

from __future__ import annotations

import ctypes
import json
import os
import pathlib
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request


REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
RUST_RELEASE_DIR = REPO_ROOT / "rust" / "target" / "release"
SERVER_BIN = RUST_RELEASE_DIR / "torn-note-server"
MCP_GUARD_BIN = RUST_RELEASE_DIR / "mcp-guard-server"
MCP_GUARD_PORT = 18091
MCP_GUARD_ADDR = f"127.0.0.1:{MCP_GUARD_PORT}"
MCP_GUARD_URL = f"http://{MCP_GUARD_ADDR}"
MCP_ADMIN_TOKEN = "prod-mcp-admin-token-e2e-blackbox"

ADMIN_TOKEN = "prod-admin-token-e2e-blackbox-0123456789abcdef"
RP_SECRET = "prod-rp-secret-e2e-blackbox-0123456789abcdef"
K_TRAP_HEX = "".join(f"{(i * 19 + 7) & 0xFF:02x}" for i in range(32))
MASTER_SEED_HEX = "".join(f"{(i * 31 + 11) & 0xFF:02x}" for i in range(32))

NODE_A_PORT = 18081
NODE_B_PORT = 18082
NODE_A_ADDR = f"127.0.0.1:{NODE_A_PORT}"
NODE_B_ADDR = f"127.0.0.1:{NODE_B_PORT}"
NODE_A_URL = f"http://{NODE_A_ADDR}"
NODE_B_URL = f"http://{NODE_B_ADDR}"


class TornBuffer(ctypes.Structure):
    _fields_ = [
        ("ptr", ctypes.POINTER(ctypes.c_uint8)),
        ("len", ctypes.c_size_t),
        ("cap", ctypes.c_size_t),
        ("status", ctypes.c_int32),
    ]


class SdkCoreBridge:
    def __init__(self, lib_path: pathlib.Path) -> None:
        self.lib = ctypes.CDLL(str(lib_path))
        self.lib.torn_note_sdk_free_buffer.argtypes = [TornBuffer]
        self.lib.torn_note_sdk_free_buffer.restype = None

        self.lib.torn_note_sdk_enroll_device_with_hw_gate.argtypes = [
            ctypes.c_char_p,
            ctypes.c_size_t,
        ]
        self.lib.torn_note_sdk_enroll_device_with_hw_gate.restype = TornBuffer

        self.lib.torn_note_sdk_advance_epoch.argtypes = [
            ctypes.c_char_p,
            ctypes.c_size_t,
        ]
        self.lib.torn_note_sdk_advance_epoch.restype = TornBuffer

        self.lib.torn_note_sdk_mint_single_pass_vp.argtypes = [
            ctypes.c_char_p,
            ctypes.c_size_t,
        ]
        self.lib.torn_note_sdk_mint_single_pass_vp.restype = TornBuffer

        self.lib.torn_note_sdk_build_rfc8693_token_exchange_body.argtypes = [
            ctypes.c_char_p,
            ctypes.c_size_t,
        ]
        self.lib.torn_note_sdk_build_rfc8693_token_exchange_body.restype = TornBuffer

        self.lib.torn_note_sdk_derive_fido2_channel_binding.argtypes = [
            ctypes.c_char_p,
            ctypes.c_size_t,
        ]
        self.lib.torn_note_sdk_derive_fido2_channel_binding.restype = TornBuffer

    def _call_json(self, fn, payload_obj: dict) -> bytes:
        raw_in = json.dumps(payload_obj).encode("utf-8")
        buf = fn(raw_in, len(raw_in))
        try:
            data = ctypes.string_at(buf.ptr, buf.len) if buf.len > 0 else b""
            if buf.status != 0:
                raise RuntimeError(
                    f"SDK FFI error status={buf.status}: {data.decode('utf-8', 'replace')}"
                )
            return data
        finally:
            self.lib.torn_note_sdk_free_buffer(buf)

    def enroll_with_hw_gate(
        self, seed_hex: str, t_max: int = 365, max_k: int = 16, hash_profile: int = 0
    ) -> dict:
        out = self._call_json(
            self.lib.torn_note_sdk_enroll_device_with_hw_gate,
            {
                "seed_hex": seed_hex,
                "t_max": t_max,
                "max_k": max_k,
                "hash_profile": hash_profile,
            },
        )
        return json.loads(out.decode("utf-8"))

    def advance_epoch(self, state: dict, hw_signing_key_hex: str) -> dict:
        out = self._call_json(
            self.lib.torn_note_sdk_advance_epoch,
            {"state": state, "hw_signing_key_hex": hw_signing_key_hex},
        )
        return json.loads(out.decode("utf-8"))

    def mint_single_pass_vp(
        self,
        state: dict,
        delegation_vc_hex: str,
        batch_manifest_vc_hex: str,
        batch_id: str,
        aud: str,
        route_scope: str,
        nonce: str,
        channel_binding_hex: str,
        pq_enrollment_cert_hex: str | None = None,
    ) -> dict:
        out = self._call_json(
            self.lib.torn_note_sdk_mint_single_pass_vp,
            {
                "state": state,
                "delegation_vc_hex": delegation_vc_hex,
                "batch_manifest_vc_hex": batch_manifest_vc_hex,
                "batch_id": batch_id,
                "aud": aud,
                "route_scope": route_scope,
                "nonce": nonce,
                "channel_binding_hex": channel_binding_hex,
                "pq_enrollment_cert_hex": pq_enrollment_cert_hex,
            },
        )
        return json.loads(out.decode("utf-8"))

    def build_rfc8693_body(
        self,
        vp_cose_hex: str,
        aud: str,
        nonce: str,
        channel_binding_hex: str,
        pqc_profile: str,
        leaf_context: dict | None,
        hw_epoch_token_hex: str | None,
        pq_proof_hex: str | None = None,
    ) -> bytes:
        return self._call_json(
            self.lib.torn_note_sdk_build_rfc8693_token_exchange_body,
            {
                "vp_cose_hex": vp_cose_hex,
                "aud": aud,
                "nonce": nonce,
                "channel_binding_hex": channel_binding_hex,
                "pqc_profile": pqc_profile,
                "leaf_context": leaf_context,
                "hw_epoch_token_hex": hw_epoch_token_exchange(hw_epoch_token_hex),
                "pq_proof_hex": pq_proof_hex,
            },
        )

    def derive_fido2_channel_binding(
        self, rp_id: str, auth_data_hex: str, client_data_hash_hex: str
    ) -> str:
        out = self._call_json(
            self.lib.torn_note_sdk_derive_fido2_channel_binding,
            {
                "rp_id": rp_id,
                "auth_data_hex": auth_data_hex,
                "client_data_hash_hex": client_data_hash_hex,
            },
        )
        return json.loads(out.decode("utf-8"))["channel_binding_hex"]


def hw_epoch_token_exchange(val: str | None) -> str | None:
    return val


def find_sdk_shared_lib() -> pathlib.Path:
    for candidate in (
        RUST_RELEASE_DIR / "libtorn_note_sdk_core.dylib",
        RUST_RELEASE_DIR / "libtorn_note_sdk_core.so",
        RUST_RELEASE_DIR / "torn_note_sdk_core.dll",
    ):
        if candidate.exists():
            return candidate
    raise FileNotFoundError(f"Could not find libtorn_note_sdk_core in {RUST_RELEASE_DIR}")


def http_request(
    method: str,
    url: str,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 5.0,
) -> tuple[int, dict[str, str], bytes, float]:
    req_headers = headers.copy() if headers else {}
    req = urllib.request.Request(url, data=body, headers=req_headers, method=method)
    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            ms = (time.perf_counter() - t0) * 1000.0
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status, hdrs, raw, ms
    except urllib.error.HTTPError as e:
        raw = e.read()
        ms = (time.perf_counter() - t0) * 1000.0
        hdrs = {k.lower(): v for k, v in e.headers.items()}
        return e.code, hdrs, raw, ms


def wait_for_status(
    url: str,
    expected_status: int,
    timeout_s: float = 10.0,
    proc: subprocess.Popen | None = None,
) -> tuple[int, bytes, float]:
    deadline = time.monotonic() + timeout_s
    last_err = None
    while time.monotonic() < deadline:
        if proc is not None and proc.poll() is not None:
            stderr_out = proc.stderr.read() if proc.stderr else ""
            raise RuntimeError(
                f"Process exited prematurely rc={proc.returncode} while waiting for {url}: {stderr_out}"
            )
        try:
            status, _, body, ms = http_request("GET", url, timeout=1.0)
            if status == expected_status:
                return status, body, ms
        except Exception as exc:
            last_err = exc
        time.sleep(0.05)
    raise TimeoutError(f"Timed out waiting for {url} -> {expected_status} (last_err={last_err})")


def write_secrets_dir(secrets_dir: pathlib.Path, hw_gate_pk_hex: str) -> None:
    secrets_dir.mkdir(parents=True, exist_ok=True)
    (secrets_dir / "TORN_ADMIN_TOKEN").write_text(ADMIN_TOKEN)
    (secrets_dir / "TORN_RP_SECRET").write_text(RP_SECRET)
    (secrets_dir / "TORN_K_TRAP_HEX").write_text(K_TRAP_HEX)
    (secrets_dir / "TORN_MASTER_SEED_HEX").write_text(MASTER_SEED_HEX)
    (secrets_dir / "TORN_HW_GATE_PK_HEX").write_text(hw_gate_pk_hex)


def spawn_server(
    bind_addr: str,
    secrets_dir: pathlib.Path,
    wal_dir: pathlib.Path,
    mesh_peers: str,
) -> subprocess.Popen:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "TORN_BIND_ADDR": bind_addr,
        "TORN_SECRETS_DIR": str(secrets_dir),
        "TORN_WAL_DIR": str(wal_dir),
        "TORN_MESH_PEERS": mesh_peers,
    }
    return subprocess.Popen(
        [str(SERVER_BIN)],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )


def terminate_proc(proc: subprocess.Popen | None) -> None:
    if proc is None:
        return
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=3.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3.0)


def raw_tcp_http(host: str, port: int, payload: bytes) -> tuple[int, bytes, float]:
    t0 = time.perf_counter()
    with socket.create_connection((host, port), timeout=5.0) as sock:
        sock.sendall(payload)
        sock.shutdown(socket.SHUT_WR)
        chunks = []
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            chunks.append(chunk)
    ms = (time.perf_counter() - t0) * 1000.0
    raw = b"".join(chunks)
    first_line = raw.split(b"\r\n", 1)[0].decode("utf-8", "replace")
    parts = first_line.split()
    code = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
    return code, raw, ms


def log_step(label: str, msg: str, latency_ms: float | None = None) -> None:
    if latency_ms is None:
        print(f"[{label}] {msg}", flush=True)
    else:
        print(f"[{label}] {msg} ({latency_ms:.3f} ms)", flush=True)


def main() -> int:
    if not SERVER_BIN.exists():
        raise FileNotFoundError(f"Missing release server binary: {SERVER_BIN}")
    sdk = SdkCoreBridge(find_sdk_shared_lib())

    with tempfile.TemporaryDirectory(prefix="torn-e2e-blackbox-") as tmp_root:
        tmp = pathlib.Path(tmp_root)
        empty_secrets = tmp / "empty_secrets"
        empty_secrets.mkdir()
        secrets_dir = tmp / "secrets"
        wal_a = tmp / "wal_a"
        wal_b = tmp / "wal_b"

        suite_t0 = time.perf_counter()
        proc_a: subprocess.Popen | None = None
        proc_b: subprocess.Popen | None = None

        try:
            # ------------------------------------------------------------------
            # Step 1: Fail-Closed Startup Gate (no secrets)
            # ------------------------------------------------------------------
            t0 = time.perf_counter()
            fail_res = subprocess.run(
                [str(SERVER_BIN)],
                env={
                    "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                    "TORN_SECRETS_DIR": str(empty_secrets),
                },
                capture_output=True,
                text=True,
                timeout=5.0,
            )
            ms = (time.perf_counter() - t0) * 1000.0
            assert fail_res.returncode != 0, f"Expected non-zero exit without secrets, got {fail_res.returncode}"
            assert "fatal startup configuration error" in fail_res.stderr, fail_res.stderr
            log_step("TEST-1", f"Fail-closed startup exited rc={fail_res.returncode} cleanly", ms)

            # ------------------------------------------------------------------
            # Pre-Step: Derive client device + HW gate PK via compiled sdk-core
            # ------------------------------------------------------------------
            t0 = time.perf_counter()
            dev_seed_hex = "42" * 32
            enrolled = sdk.enroll_with_hw_gate(dev_seed_hex, t_max=365, max_k=16, hash_profile=0)
            ms = (time.perf_counter() - t0) * 1000.0
            state = enrolled["state"]
            assert "s0_raw" not in state and "s0_raw" not in json.dumps(state), "s0_raw must be absent!"
            epoch1_secret = list(state["epoch_secret_raw"])
            c0_hex = bytes(state["c0"]).hex()
            holder_pk_hex = enrolled["holder_pk_hex"]
            hw_signing_key_hex = enrolled["hw_signing_key_hex"]
            hw_verifying_key_hex = enrolled["hw_verifying_key_hex"]
            log_step(
                "TEST-3a",
                f"sdk-core enrolled c0={c0_hex[:16]}... epoch={state['epoch_t']} (s0_raw absent)",
                ms,
            )

            write_secrets_dir(secrets_dir, hw_verifying_key_hex)

            # ------------------------------------------------------------------
            # Step 2: Two-Node Live Cluster Boot & /readyz Hydration Gate
            # ------------------------------------------------------------------
            # Start Node B FIRST while Node A is offline so Node B proves 503 pre-hydration.
            t_boot = time.perf_counter()
            proc_b = spawn_server(NODE_B_ADDR, secrets_dir, wal_b, NODE_A_ADDR)
            wait_for_status(f"{NODE_B_URL}/healthz", 200, timeout_s=10.0, proc=proc_b)

            st_ready_pre, _, body_ready_pre, ms_r_pre = http_request("GET", f"{NODE_B_URL}/readyz")
            assert st_ready_pre == 503, f"Expected Node B /readyz 503 pre-hydration, got {st_ready_pre}"

            aud = "https://orders.tornnote.local"
            # Bind a real W3C WebAuthn / FIDO2 assertion (37 B authData || 32 B clientDataHash) into 4-anchor cb
            fido_auth_data_hex = ("21" * 32) + "05" + "00000001"
            fido_cdh_hex = "cd" * 32
            cb_hex = sdk.derive_fido2_channel_binding(
                "orders.tornnote.local", fido_auth_data_hex, fido_cdh_hex
            )
            assert len(cb_hex) == 64
            ch_req = json.dumps({"aud": aud, "channel_binding": cb_hex}).encode("utf-8")
            st_ch_pre, _, body_ch_pre, ms_ch_pre = http_request(
                "POST",
                f"{NODE_B_URL}/v1/auth/challenge",
                body=ch_req,
                headers={"Content-Type": "application/json"},
            )
            assert st_ch_pre == 503, f"Expected Node B /v1/auth/challenge 503 pre-hydration, got {st_ch_pre}"
            log_step(
                "TEST-2a",
                f"Node B unhydrated blocked: /readyz={st_ready_pre}, /v1/auth/challenge={st_ch_pre}",
                ms_r_pre + ms_ch_pre,
            )

            # Start Node A and wait for live TCP 1-RTT hydration to bring both nodes ready
            proc_a = spawn_server(NODE_A_ADDR, secrets_dir, wal_a, NODE_B_ADDR)
            wait_for_status(f"{NODE_A_URL}/healthz", 200, timeout_s=10.0, proc=proc_a)
            _, ready_a_body, _ = wait_for_status(f"{NODE_A_URL}/readyz", 200, timeout_s=10.0, proc=proc_a)
            _, ready_b_body, _ = wait_for_status(f"{NODE_B_URL}/readyz", 200, timeout_s=10.0, proc=proc_b)
            ms_cluster = (time.perf_counter() - t_boot) * 1000.0
            log_step(
                "TEST-2b",
                f"Node A + Node B live TCP hydrated & ready: A={json.loads(ready_a_body)['status']}, B={json.loads(ready_b_body)['status']}",
                ms_cluster,
            )

            # ------------------------------------------------------------------
            # Step 3: Admin Server Enrollment, Epoch 1 -> 2 & Mint 3 Folded VPs
            # ------------------------------------------------------------------
            enroll_req = json.dumps(
                {
                    "c0_hex": c0_hex,
                    "holder_pk_hex": holder_pk_hex,
                    "holder_pq_pk_hex": enrolled["holder_pq_pk_hex"],
                    "hw_gate_pk_hex": hw_verifying_key_hex,
                    "t_max": 365,
                    "max_k": 16,
                    "batch_id": "e2e-blackbox-batch-1",
                }
            ).encode("utf-8")
            st_enr, _, enr_raw, ms_enr = http_request(
                "POST",
                f"{NODE_A_URL}/admin/v1/enroll",
                body=enroll_req,
                headers={
                    "Authorization": f"Bearer {ADMIN_TOKEN}",
                    "Content-Type": "application/json",
                },
            )
            assert st_enr == 200, f"/admin/v1/enroll failed ({st_enr}): {enr_raw.decode()}"
            enr_data = json.loads(enr_raw.decode("utf-8"))
            del_vc_hex = enr_data["delegation_vc_hex"]
            batch_vc_hex = enr_data["batch_manifest_vc_hex"]
            batch_id = enr_data["batch_id"]
            pq_cert_hex = enr_data["pq_enrollment_cert_hex"]

            # Forward-secret epoch advance 1 -> 2
            t0 = time.perf_counter()
            state = sdk.advance_epoch(state, hw_signing_key_hex)
            ms_adv = (time.perf_counter() - t0) * 1000.0
            assert state["epoch_t"] == 2, f"Expected epoch_t=2, got {state['epoch_t']}"
            assert state["epoch_secret_raw"] != epoch1_secret, "Old epoch_secret_raw must be replaced/erased!"
            assert "s0_raw" not in state, "s0_raw must stay absent after advance"
            log_step(
                "TEST-3b",
                f"Epoch advanced 1 -> {state['epoch_t']} forward-secretly, old secret erased, server enrolled batch={batch_id}",
                ms_enr + ms_adv,
            )

            # Issue 3 real stateless challenges on Node A & mint 3 real Plonky3FoldedSpend VPs
            # (STARK AIR uses 1-based note_j = 1, 2, 3 corresponding to ordinal indices 0, 1, 2)
            state_with_note1_unspent = json.loads(json.dumps(state))
            challenges = []
            vps = []
            for idx in range(3):
                st_c, _, ch_body, ms_c = http_request(
                    "POST",
                    f"{NODE_A_URL}/v1/auth/challenge",
                    body=ch_req,
                    headers={"Content-Type": "application/json"},
                )
                assert st_c == 200, f"Challenge {idx} failed ({st_c}): {ch_body}"
                ch_json = json.loads(ch_body.decode("utf-8"))
                nonce = ch_json["nonce"]
                assert nonce.startswith("tn4_"), f"Expected tn4_ prefix, got {nonce}"

                t0 = time.perf_counter()
                minted = sdk.mint_single_pass_vp(
                    state=state,
                    delegation_vc_hex=del_vc_hex,
                    batch_manifest_vc_hex=batch_vc_hex,
                    batch_id=batch_id,
                    aud=aud,
                    route_scope="/v1/oauth/token",
                    nonce=nonce,
                    channel_binding_hex=cb_hex,
                    pq_enrollment_cert_hex=pq_cert_hex,
                )
                ms_m = (time.perf_counter() - t0) * 1000.0
                state = minted["updated_state"]
                challenges.append(nonce)
                vps.append(minted)
                log_step(
                    f"TEST-3c[{idx}]",
                    f"Minted Plonky3FoldedSpend VP (note_j={minted['leaf_context']['leaf_idx']}, {len(minted['authorization_vp_hex']) // 2} B) for nonce={nonce[:18]}...",
                    ms_c + ms_m,
                )

            # ------------------------------------------------------------------
            # Step 4: Full OAuth 2.0 Flow, Cross-Replica Introspect & Envoy ext_authz
            # ------------------------------------------------------------------
            vp0 = vps[0]
            body0 = sdk.build_rfc8693_body(
                vp_cose_hex=vp0["authorization_vp_hex"],
                aud=aud,
                nonce=challenges[0],
                channel_binding_hex=cb_hex,
                pqc_profile="plonky3-blake3",
                leaf_context=vp0["leaf_context"],
                hw_epoch_token_hex=vp0["hw_epoch_token_hex"],
                pq_proof_hex=vp0["pq_proof_hex"],
            )
            st_tok0, _, tok0_raw, ms_tok0 = http_request(
                "POST",
                f"{NODE_A_URL}/v1/oauth/token",
                body=body0,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            assert st_tok0 == 200, f"/v1/oauth/token failed ({st_tok0}): {tok0_raw}"
            tok0 = json.loads(tok0_raw.decode("utf-8"))
            bearer0 = tok0["access_token"]
            assert len(bearer0) == 271, f"Expected 271 B b64url token, got {len(bearer0)}"
            assert len(tok0["next_challenge"]) == 555

            # Cross-replica introspect on Node B
            intro0_req = urllib.parse.urlencode({"token": bearer0}).encode("utf-8")
            st_in0, _, in0_raw, ms_in0 = http_request(
                "POST",
                f"{NODE_B_URL}/v1/oauth/introspect",
                body=intro0_req,
                headers={
                    "Authorization": f"Bearer {RP_SECRET}",
                    "Content-Type": "application/x-www-form-urlencoded",
                },
            )
            assert st_in0 == 200
            in0 = json.loads(in0_raw.decode("utf-8"))
            assert in0["active"] is True, f"Expected cross-replica active=True on Node B, got {in0}"
            assert in0["epoch_t"] == 2 and in0["aud"] == aud

            # Envoy ext_authz fail-closed checks on Node B
            st_env_ok, env_hdrs, _, ms_env_ok = http_request(
                "GET",
                f"{NODE_B_URL}/v1/envoy/ext-authz/orders",
                headers={
                    "Authorization": f"Bearer {bearer0}",
                    "X-TornNote-RP-Auth": RP_SECRET,
                },
            )
            assert st_env_ok == 200, f"Expected Envoy ext-authz 200, got {st_env_ok}"
            sub_hdr = env_hdrs.get("x-tornnote-sub", "")
            assert sub_hdr == f"urn:torn-note:c0:{c0_hex}", f"Unexpected X-TornNote-Sub: {sub_hdr}"

            st_env_bad, _, _, ms_env_bad = http_request(
                "GET",
                f"{NODE_B_URL}/v1/envoy/ext-authz/orders",
                headers={
                    "Authorization": "Bearer AAAA_invalid_shadow_token_BBBB",
                    "X-TornNote-RP-Auth": RP_SECRET,
                },
            )
            assert st_env_bad == 401, f"Expected Envoy ext-authz 401 on invalid token, got {st_env_bad}"
            log_step(
                "TEST-4",
                f"OAuth token ({len(bearer0)} B b64url) on Node A -> cross-replica active=true on Node B -> Envoy 200 (sub={sub_hdr[:28]}...) / bad=401",
                ms_tok0 + ms_in0 + ms_env_ok + ms_env_bad,
            )

            # Note 1 was spent on Node A. Present it again under fresh challenges on both nodes.
            for node_url in (NODE_A_URL, NODE_B_URL):
                _, _, ch_body, _ = http_request(
                    "POST",
                    f"{node_url}/v1/auth/challenge",
                    body=ch_req,
                    headers={"Content-Type": "application/json"},
                )
                fresh_nonce = json.loads(ch_body)["nonce"]
                reused = sdk.mint_single_pass_vp(
                    state=state_with_note1_unspent,
                    delegation_vc_hex=del_vc_hex,
                    batch_manifest_vc_hex=batch_vc_hex,
                    batch_id=batch_id,
                    aud=aud,
                    route_scope="/v1/oauth/token",
                    nonce=fresh_nonce,
                    channel_binding_hex=cb_hex,
                    pq_enrollment_cert_hex=pq_cert_hex,
                )
                assert reused["leaf_context"]["leaf_idx"] == vp0["leaf_context"]["leaf_idx"]
                assert reused["nullifier_hex"] != vp0["nullifier_hex"]
                _, _, raw, _ = http_request(
                    "POST",
                    f"{node_url}/v1/oauth/token",
                    body=sdk.build_rfc8693_body(
                        vp_cose_hex=reused["authorization_vp_hex"],
                        aud=aud,
                        nonce=fresh_nonce,
                        channel_binding_hex=cb_hex,
                        pqc_profile="plonky3-blake3",
                        leaf_context=reused["leaf_context"],
                        hw_epoch_token_hex=reused["hw_epoch_token_hex"],
                        pq_proof_hex=reused["pq_proof_hex"],
                    ),
                    headers={"Content-Type": "application/x-www-form-urlencoded"},
                )
                _, _, raw, _ = http_request(
                    "POST",
                    f"{node_url}/v1/oauth/introspect",
                    body=urllib.parse.urlencode({"token": json.loads(raw)["access_token"]}).encode(),
                    headers={
                        "Authorization": f"Bearer {RP_SECRET}",
                        "Content-Type": "application/x-www-form-urlencoded",
                    },
                )
                assert json.loads(raw)["active"] is False, f"spent note reused on {node_url}"
            log_step("TEST-4b", "Spent note rejected under fresh challenges on Node A and Node B")

            # ------------------------------------------------------------------
            # Step 5: Cross-Node Replay Detection & Surgical Leaf Decoy Isolation
            # ------------------------------------------------------------------
            # Replay spent note 0 on Node B (synced over live TCP from Node A)
            st_rep, _, rep_raw, ms_rep = http_request(
                "POST",
                f"{NODE_B_URL}/v1/oauth/token",
                body=body0,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            assert st_rep == 200
            rep_tok = json.loads(rep_raw.decode("utf-8"))
            assert len(rep_tok["access_token"]) == 271
            st_rep_in, _, rep_in_raw, ms_rep_in = http_request(
                "POST",
                f"{NODE_B_URL}/v1/oauth/introspect",
                body=urllib.parse.urlencode({"token": rep_tok["access_token"]}).encode("utf-8"),
                headers={
                    "Authorization": f"Bearer {RP_SECRET}",
                    "Content-Type": "application/x-www-form-urlencoded",
                },
            )
            assert st_rep_in == 200
            assert json.loads(rep_in_raw.decode("utf-8"))["active"] is False, "Replay on Node B must twist to active=false!"

            st_rep_env, _, _, _ = http_request(
                "GET",
                f"{NODE_B_URL}/v1/envoy/ext-authz/orders",
                headers={
                    "Authorization": f"Bearer {rep_tok['access_token']}",
                    "X-TornNote-RP-Auth": RP_SECRET,
                },
            )
            assert st_rep_env == 401, f"Shadow token must get Envoy 401, got {st_rep_env}"

            # Decoy note #1 (STARK note_j = 2) on Node A -> Node B receives live broadcast
            vp1 = vps[1]
            vp2 = vps[2]
            decoy_req = json.dumps(
                {
                    "aud": aud,
                    "route_scope": "/v1/oauth/token",
                    "leaf_idx": vp1["leaf_context"]["leaf_idx"],
                    "epoch_t": 2,
                }
            ).encode("utf-8")
            st_dec, _, dec_raw, ms_dec = http_request(
                "POST",
                f"{NODE_A_URL}/admin/v1/decoy-leaf",
                body=decoy_req,
                headers={
                    "Authorization": f"Bearer {ADMIN_TOKEN}",
                    "Content-Type": "application/json",
                },
            )
            assert st_dec == 200, f"Decoy failed ({st_dec}): {dec_raw}"

            # Build POST bodies with ZERO x-tornnote-leaf-* / leaf_* fields (`leaf_context=None`)
            # while keeping `epoch_t=2` so FoldedSpend verifies against epoch 2.
            body1_no_leaf_hdr = (
                sdk.build_rfc8693_body(
                    vp_cose_hex=vp1["authorization_vp_hex"],
                    aud=aud,
                    nonce=challenges[1],
                    channel_binding_hex=cb_hex,
                    pqc_profile="plonky3-blake3",
                    leaf_context=None,
                    hw_epoch_token_hex=vp1["hw_epoch_token_hex"],
                    pq_proof_hex=vp1["pq_proof_hex"],
                )
                + b"&epoch_t=2"
            )
            assert b"leaf_addr" not in body1_no_leaf_hdr and b"leaf_idx" not in body1_no_leaf_hdr

            st_d1, _, d1_raw, ms_d1 = http_request(
                "POST",
                f"{NODE_B_URL}/v1/oauth/token",
                body=body1_no_leaf_hdr,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            assert st_d1 == 200
            d1_tok = json.loads(d1_raw.decode("utf-8"))["access_token"]
            assert len(d1_tok) == 271
            _, _, d1_in_raw, _ = http_request(
                "POST",
                f"{NODE_B_URL}/v1/oauth/introspect",
                body=urllib.parse.urlencode({"token": d1_tok}).encode("utf-8"),
                headers={
                    "Authorization": f"Bearer {RP_SECRET}",
                    "Content-Type": "application/x-www-form-urlencoded",
                },
            )
            assert json.loads(d1_in_raw.decode("utf-8"))["active"] is False, (
                "Decoyed note #1 must twist to -1 on Node B even with ZERO leaf hints!"
            )

            # Sibling note #2 (with ZERO leaf hints, still authenticates on +1)
            body2_no_leaf_hdr = (
                sdk.build_rfc8693_body(
                    vp_cose_hex=vp2["authorization_vp_hex"],
                    aud=aud,
                    nonce=challenges[2],
                    channel_binding_hex=cb_hex,
                    pqc_profile="plonky3-blake3",
                    leaf_context=None,
                    hw_epoch_token_hex=vp2["hw_epoch_token_hex"],
                    pq_proof_hex=vp2["pq_proof_hex"],
                )
                + b"&epoch_t=2"
            )
            st_d2, _, d2_raw, ms_d2 = http_request(
                "POST",
                f"{NODE_B_URL}/v1/oauth/token",
                body=body2_no_leaf_hdr,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            assert st_d2 == 200
            d2_tok = json.loads(d2_raw.decode("utf-8"))["access_token"]
            _, _, d2_in_raw, _ = http_request(
                "POST",
                f"{NODE_B_URL}/v1/oauth/introspect",
                body=urllib.parse.urlencode({"token": d2_tok}).encode("utf-8"),
                headers={
                    "Authorization": f"Bearer {RP_SECRET}",
                    "Content-Type": "application/x-www-form-urlencoded",
                },
            )
            d2_in = json.loads(d2_in_raw.decode("utf-8"))
            assert d2_in["active"] is True, f"Healthy sibling note #2 must pass +1, got {d2_in}"
            log_step(
                "TEST-5",
                f"Replay on Node B twisted (-1 / Envoy 401); surgical decoy (no leaf hints) isolated decoyed note (-1) while sibling passed (+1)",
                ms_rep + ms_rep_in + ms_dec + ms_d1 + ms_d2,
            )

            # ------------------------------------------------------------------
            # Step 6: Unauthenticated D_neck Victim C_0 DoS Immunity
            # ------------------------------------------------------------------
            # Tamper the issuer signature on batch_manifest_vc_hex (provenance_verified=false)
            # while still embedding victim c0 inside BatchManifestSubjectClaims!
            batch_vc_bytes = bytearray(bytes.fromhex(batch_vc_hex))
            batch_vc_bytes[-1] ^= 0xFF
            tampered_batch_hex = bytes(batch_vc_bytes).hex()

            # Mint an unauthenticated probe VP embedding victim C_0
            _, _, probe_ch_raw, _ = http_request(
                "POST",
                f"{NODE_A_URL}/v1/auth/challenge",
                body=ch_req,
                headers={"Content-Type": "application/json"},
            )
            probe_nonce = json.loads(probe_ch_raw.decode("utf-8"))["nonce"]
            probe_mint = sdk.mint_single_pass_vp(
                state=state,
                delegation_vc_hex=del_vc_hex,
                batch_manifest_vc_hex=tampered_batch_hex,
                batch_id=batch_id,
                aud=aud,
                route_scope="/v1/oauth/token",
                nonce=probe_nonce,
                channel_binding_hex=cb_hex,
                pq_enrollment_cert_hex=pq_cert_hex,
            )
            state = probe_mint["updated_state"]
            probe_body = (
                sdk.build_rfc8693_body(
                    vp_cose_hex=probe_mint["authorization_vp_hex"],
                    aud=aud,
                    nonce=probe_nonce,
                    channel_binding_hex=cb_hex,
                    pqc_profile="plonky3-blake3",
                    leaf_context=None,
                    hw_epoch_token_hex=probe_mint["hw_epoch_token_hex"],
                    pq_proof_hex=probe_mint["pq_proof_hex"],
                )
                + b"&epoch_t=2"
            )
            st_pr, _, pr_raw, ms_pr = http_request(
                "POST",
                f"{NODE_A_URL}/v1/oauth/token",
                body=probe_body,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            assert st_pr == 200
            shadow_tok = json.loads(pr_raw.decode("utf-8"))["access_token"]

            t0 = time.perf_counter()
            cur_tok = shadow_tok
            for step_i in range(6):
                st_step, _, step_raw, _ = http_request(
                    "POST",
                    f"{NODE_A_URL}/v1/oauth/introspect",
                    body=json.dumps({"token": cur_tok}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                )
                assert st_step == 200
                step_json = json.loads(step_raw.decode("utf-8"))
                assert step_json["active"] is False
                cur_tok = step_json["next_token"]
            ms_neck = (time.perf_counter() - t0) * 1000.0

            _, _, siem_raw, _ = http_request(
                "GET",
                f"{NODE_A_URL}/admin/v1/siem",
                headers={"Authorization": f"Bearer {ADMIN_TOKEN}"},
            )
            siem_events = json.loads(siem_raw.decode("utf-8"))
            assert any(ev["event_type"] == "klein_trap_neck" for ev in siem_events), siem_events

            # Victim honest login MUST still succeed (+1)
            _, _, vic_ch_raw, _ = http_request(
                "POST",
                f"{NODE_A_URL}/v1/auth/challenge",
                body=ch_req,
                headers={"Content-Type": "application/json"},
            )
            vic_nonce = json.loads(vic_ch_raw.decode("utf-8"))["nonce"]
            vic_mint = sdk.mint_single_pass_vp(
                state=state,
                delegation_vc_hex=del_vc_hex,
                batch_manifest_vc_hex=batch_vc_hex,
                batch_id=batch_id,
                aud=aud,
                route_scope="/v1/oauth/token",
                nonce=vic_nonce,
                channel_binding_hex=cb_hex,
                pq_enrollment_cert_hex=pq_cert_hex,
            )
            state = vic_mint["updated_state"]
            vic_body = (
                sdk.build_rfc8693_body(
                    vp_cose_hex=vic_mint["authorization_vp_hex"],
                    aud=aud,
                    nonce=vic_nonce,
                    channel_binding_hex=cb_hex,
                    pqc_profile="plonky3-blake3",
                    leaf_context=None,
                    hw_epoch_token_hex=vic_mint["hw_epoch_token_hex"],
                    pq_proof_hex=vic_mint["pq_proof_hex"],
                )
                + b"&epoch_t=2"
            )
            _, _, vic_tok_raw, ms_vic_tok = http_request(
                "POST",
                f"{NODE_A_URL}/v1/oauth/token",
                body=vic_body,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            vic_tok = json.loads(vic_tok_raw.decode("utf-8"))["access_token"]
            _, _, vic_in_raw, ms_vic_in = http_request(
                "POST",
                f"{NODE_A_URL}/v1/oauth/introspect",
                body=urllib.parse.urlencode({"token": vic_tok}).encode("utf-8"),
                headers={
                    "Authorization": f"Bearer {RP_SECRET}",
                    "Content-Type": "application/x-www-form-urlencoded",
                },
            )
            assert json.loads(vic_in_raw.decode("utf-8"))["active"] is True, (
                "Honest victim C_0 MUST remain unrevoked after 6 unauthenticated D_neck probes!"
            )
            log_step(
                "TEST-6",
                f"6 unauthenticated D_neck probes logged SIEM telemetry; victim C_0 stayed unrevoked and authenticated (+1)",
                ms_pr + ms_neck + ms_vic_tok + ms_vic_in,
            )

            # ------------------------------------------------------------------
            # Step 7: Crash-Restart WAL Persistence (SIGKILL + Reboot)
            # ------------------------------------------------------------------
            t0 = time.perf_counter()
            os.kill(proc_a.pid, signal.SIGKILL)
            proc_a.wait(timeout=5.0)
            proc_a = None

            # Restart Node A pointing strictly to same TORN_WAL_DIR with ZERO mesh peers
            # so replay rejection is guaranteed to come from disk WAL recovery!
            proc_a = spawn_server(NODE_A_ADDR, secrets_dir, wal_a, "")
            wait_for_status(f"{NODE_A_URL}/healthz", 200, timeout_s=10.0, proc=proc_a)
            wait_for_status(f"{NODE_A_URL}/readyz", 200, timeout_s=10.0, proc=proc_a)
            ms_wal_boot = (time.perf_counter() - t0) * 1000.0

            st_wal_rep, _, wal_rep_raw, ms_wal_rep = http_request(
                "POST",
                f"{NODE_A_URL}/v1/oauth/token",
                body=body0,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            assert st_wal_rep == 200
            wal_rep_tok = json.loads(wal_rep_raw.decode("utf-8"))["access_token"]
            _, _, wal_in_raw, _ = http_request(
                "POST",
                f"{NODE_A_URL}/v1/oauth/introspect",
                body=urllib.parse.urlencode({"token": wal_rep_tok}).encode("utf-8"),
                headers={
                    "Authorization": f"Bearer {RP_SECRET}",
                    "Content-Type": "application/x-www-form-urlencoded",
                },
            )
            assert json.loads(wal_in_raw.decode("utf-8"))["active"] is False, (
                "Post-SIGKILL WAL restart MUST reject replayed note #0!"
            )
            log_step(
                "TEST-7",
                "SIGKILL + cold TORN_WAL_DIR reboot (no mesh peers) still blocked replay of note #0 (active=false)",
                ms_wal_boot + ms_wal_rep,
            )

            # ------------------------------------------------------------------
            # Step 8: Edge Hardening & Default 6000 us Twist Padder Timing Floor
            # ------------------------------------------------------------------
            st_m_unauth, _, _, ms_m1 = http_request("GET", f"{NODE_A_URL}/metrics")
            assert st_m_unauth == 401, f"Expected /metrics 401 unauthenticated, got {st_m_unauth}"

            st_m_auth, _, m_body, ms_m2 = http_request(
                "GET",
                f"{NODE_A_URL}/metrics",
                headers={"Authorization": f"Bearer {ADMIN_TOKEN}"},
            )
            assert st_m_auth == 200 and b"klein_transitions_total" in m_body

            # Oversized header (> 16 KiB) -> 431
            big_val = "A" * 17000
            st_431, _, ms_431 = raw_tcp_http(
                "127.0.0.1",
                NODE_A_PORT,
                f"GET /healthz HTTP/1.1\r\nHost: {NODE_A_ADDR}\r\nX-Big: {big_val}\r\n\r\n".encode(
                    "ascii"
                ),
            )
            assert st_431 == 431, f"Expected 431 on >16KiB header, got {st_431}"

            # Transfer-Encoding: chunked smuggling -> 400
            st_te, _, ms_te = raw_tcp_http(
                "127.0.0.1",
                NODE_A_PORT,
                f"POST /v1/oauth/token HTTP/1.1\r\nHost: {NODE_A_ADDR}\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n".encode(
                    "ascii"
                ),
            )
            assert st_te == 400, f"Expected 400 on Transfer-Encoding: chunked, got {st_te}"

            # Invalid CBOR probe on /v1/oauth/token -> >= 5.5 ms default twist padder floor
            _, _, pad_ch_raw, _ = http_request(
                "POST",
                f"{NODE_A_URL}/v1/auth/challenge",
                body=ch_req,
                headers={"Content-Type": "application/json"},
            )
            pad_nonce = json.loads(pad_ch_raw.decode("utf-8"))["nonce"]
            st_pad, _, pad_raw, ms_pad = http_request(
                "POST",
                f"{NODE_A_URL}/v1/oauth/token",
                body=b"\xff\x00\xfe\x01invalid-cbor-probe",
                headers={
                    "Content-Type": "application/cose",
                    "X-TornNote-Audience": aud,
                    "X-TornNote-Nonce": pad_nonce,
                    "X-TornNote-Channel-Binding": cb_hex,
                },
            )
            assert st_pad == 200
            assert len(json.loads(pad_raw.decode("utf-8"))["access_token"]) == 271
            assert ms_pad >= 5.5, (
                f"Expected >= 5.5 ms default ConstantTimeTwistPadder floor on invalid probe, got {ms_pad:.3f} ms"
            )
            log_step(
                "TEST-8",
                f"/metrics unauth={st_m_unauth}, auth={st_m_auth}, header>16KiB={st_431}, TE={st_te}, bad_cbor_padder={ms_pad:.3f} ms (>= 5.5 ms)",
                ms_m1 + ms_m2 + ms_431 + ms_te + ms_pad,
            )

            # ------------------------------------------------------------------
            # Step 9: Live MCP Agent Access Guard Process (`products/agent-access`)
            # ------------------------------------------------------------------
            if not MCP_GUARD_BIN.exists():
                raise FileNotFoundError(
                    f"Missing release binary {MCP_GUARD_BIN}; build with cargo build --offline --locked --release --bins"
                )
            proc_mcp = subprocess.Popen(
                [str(MCP_GUARD_BIN)],
                env={
                    "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                    "TORN_MCP_BIND_ADDR": MCP_GUARD_ADDR,
                    "TORN_MCP_ADMIN_TOKEN": MCP_ADMIN_TOKEN,
                    "TORN_MCP_PADDER_US": "500",
                    "TORN_MCP_AUD": "mcp://treasury.internal",
                    "TORN_MCP_MASTER_SEED_HEX": "5a" * 31 + "01",
                    "TORN_MCP_WAL_DIR": tempfile.mkdtemp(prefix="torn-mcp-"),
                },
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                wait_for_status(f"{MCP_GUARD_URL}/healthz", 200, timeout_s=10.0, proc=proc_mcp)
                mcp_aud = "mcp://treasury.internal"
                mcp_cb_hex = "77" * 32
                mcp_seed_hex = "55" * 32
                mcp_sess = "e2e-agent-sess-01"

                def mcp_prove(
                    note_j: int, nonce_val: str, step_idx: int, args_obj: dict, agent="procurement-bot"
                ) -> dict:
                    pin = json.dumps(
                        {
                            "seed_hex": mcp_seed_hex,
                            "t_max": 365,
                            "max_k": 16,
                            "epoch_t": 1,
                            "note_j": note_j,
                            "aud": mcp_aud,
                            "nonce": nonce_val,
                            "tool_name": "transfer_funds",
                            "arguments": args_obj,
                            "agent_session_id": mcp_sess,
                            "step_index": step_idx,
                            "channel_binding_hex": mcp_cb_hex,
                            "agent_id": agent,
                            "agent_key_seed_hex": agent.encode().hex()[:64].ljust(64, "0"),
                            "delegation_depth": 1,
                        }
                    )
                    res = subprocess.run(
                        [str(MCP_GUARD_BIN), "prove-fixture"],
                        input=pin,
                        text=True,
                        capture_output=True,
                        check=True,
                    )
                    return json.loads(res.stdout)

                # Step 9.1: Issue challenge 1 & prove transfer_funds(amount=50, to="vendor-a")
                st_mc1, _, mc1_raw, ms_mc1 = http_request(
                    "POST", f"{MCP_GUARD_URL}/mcp/v1/challenge", body=b"{}",
                    headers={"Content-Type": "application/json"},
                )
                assert st_mc1 == 200
                mcp_nonce1 = json.loads(mc1_raw.decode("utf-8"))["nonce"]
                assert mcp_nonce1.startswith("tn4_")

                p1 = mcp_prove(1, mcp_nonce1, 1, {"amount": 50, "to": "vendor-a"})
                for agent in ("procurement-bot", "compromised-subtask", "healthy-sibling"):
                    known = mcp_prove(1, "unused", 0, {}, agent)
                    st_reg, _, _, _ = http_request(
                        "POST",
                        f"{MCP_GUARD_URL}/mcp/v1/register-agent",
                        body=json.dumps(
                            {
                                "agent_id": agent,
                                "root_c0_hex": known["root_c0_hex"],
                                "public_key_hex": known["agent_public_key_hex"],
                                "delegation_depth": 1,
                            }
                        ).encode("utf-8"),
                        headers={
                            "Authorization": f"Bearer {MCP_ADMIN_TOKEN}",
                            "Content-Type": "application/json",
                        },
                    )
                    assert st_reg == 200

                call1_payload = json.dumps(
                    {
                        "agent_id": "procurement-bot",
                        "agent_session_id": mcp_sess,
                        "step_index": 1,
                        "tool_name": "transfer_funds",
                        "arguments": {"to": "vendor-a", "amount": 50},
                        "aud": mcp_aud,
                        "nonce": mcp_nonce1,
                        "channel_binding_hex": mcp_cb_hex,
                        "root_c0_hex": p1["root_c0_hex"],
                        "nullifier_hex": p1["nullifier_hex"],
                        "proof": p1["proof"],
                        "agent_signature_b64url": p1["agent_signature_b64url"],
                        "delegation_depth": 1,
                    }
                ).encode("utf-8")

                st_call1, _, r_call1, ms_call1 = http_request(
                    "POST", f"{MCP_GUARD_URL}/mcp/v1/tools/call",
                    body=call1_payload, headers={"Content-Type": "application/json"},
                )
                assert st_call1 == 200, f"Expected MCP tool call 1 = 200, got {st_call1}: {r_call1}"
                j1 = json.loads(r_call1.decode("utf-8"))
                assert j1["admitted"] is True and j1["orientation"] == 1
                assert len(j1["token_b64url"]) == 271
                assert j1["tool_result"]["execution_count"] == 1

                # Step 9.2: Prompt-injected replay of the exact same capability -> 401, sigma=-1
                st_rep_mcp, _, r_rep_mcp, ms_rep_mcp = http_request(
                    "POST", f"{MCP_GUARD_URL}/mcp/v1/tools/call",
                    body=call1_payload, headers={"Content-Type": "application/json"},
                )
                assert st_rep_mcp == 401
                jr = json.loads(r_rep_mcp.decode("utf-8"))
                assert jr["admitted"] is False and jr["orientation"] == -1
                assert len(jr["token_b64url"]) == 271

                # Step 9.3: Argument tampering (amount=50000) under proof minted for amount=50 -> 401
                _, _, mc2_raw, _ = http_request(
                    "POST", f"{MCP_GUARD_URL}/mcp/v1/challenge", body=b"{}",
                    headers={"Content-Type": "application/json"},
                )
                mcp_nonce2 = json.loads(mc2_raw.decode("utf-8"))["nonce"]
                p2 = mcp_prove(2, mcp_nonce2, 2, {"amount": 50, "to": "vendor-a"})
                st_mut_mcp, _, r_mut_mcp, _ = http_request(
                    "POST",
                    f"{MCP_GUARD_URL}/mcp/v1/tools/call",
                    body=json.dumps(
                        {
                            "agent_id": "procurement-bot",
                            "agent_session_id": mcp_sess,
                            "step_index": 2,
                            "tool_name": "transfer_funds",
                            "arguments": {"amount": 50000, "to": "vendor-a"},
                            "aud": mcp_aud,
                            "nonce": mcp_nonce2,
                            "channel_binding_hex": mcp_cb_hex,
                            "root_c0_hex": p2["root_c0_hex"],
                            "nullifier_hex": p2["nullifier_hex"],
                            "proof": p2["proof"],
                            "agent_signature_b64url": p2["agent_signature_b64url"],
                            "delegation_depth": 1,
                        }
                    ).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                )
                assert st_mut_mcp == 401

                # Step 9.4: Surgical decoy on note_j=3 blocks #3 while sibling #4 executes (count==2)
                st_dec_mcp, _, _, _ = http_request(
                    "POST",
                    f"{MCP_GUARD_URL}/mcp/v1/decoy",
                    body=json.dumps({"aud": mcp_aud, "epoch_t": 1, "note_j": 3}).encode("utf-8"),
                    headers={
                        "Authorization": f"Bearer {MCP_ADMIN_TOKEN}",
                        "Content-Type": "application/json",
                    },
                )
                assert st_dec_mcp == 200

                _, _, mc3_raw, _ = http_request(
                    "POST", f"{MCP_GUARD_URL}/mcp/v1/challenge", body=b"{}",
                    headers={"Content-Type": "application/json"},
                )
                mcp_nonce3 = json.loads(mc3_raw.decode("utf-8"))["nonce"]
                p3 = mcp_prove(3, mcp_nonce3, 3, {"amount": 50, "to": "vendor-a"}, "compromised-subtask")
                st_dec_call, _, _, _ = http_request(
                    "POST",
                    f"{MCP_GUARD_URL}/mcp/v1/tools/call",
                    body=json.dumps(
                        {
                            "agent_id": "compromised-subtask",
                            "agent_session_id": mcp_sess,
                            "step_index": 3,
                            "tool_name": "transfer_funds",
                            "arguments": {"amount": 50, "to": "vendor-a"},
                            "aud": mcp_aud,
                            "nonce": mcp_nonce3,
                            "channel_binding_hex": mcp_cb_hex,
                            "root_c0_hex": p3["root_c0_hex"],
                            "nullifier_hex": p3["nullifier_hex"],
                            "proof": p3["proof"],
                            "agent_signature_b64url": p3["agent_signature_b64url"],
                            "delegation_depth": 1,
                        }
                    ).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                )
                assert st_dec_call == 401

                _, _, mc4_raw, _ = http_request(
                    "POST", f"{MCP_GUARD_URL}/mcp/v1/challenge", body=b"{}",
                    headers={"Content-Type": "application/json"},
                )
                mcp_nonce4 = json.loads(mc4_raw.decode("utf-8"))["nonce"]
                p4 = mcp_prove(4, mcp_nonce4, 4, {"amount": 50, "to": "vendor-a"}, "healthy-sibling")
                st_sib_call, _, r_sib_call, ms_sib_call = http_request(
                    "POST",
                    f"{MCP_GUARD_URL}/mcp/v1/tools/call",
                    body=json.dumps(
                        {
                            "agent_id": "healthy-sibling",
                            "agent_session_id": mcp_sess,
                            "step_index": 4,
                            "tool_name": "transfer_funds",
                            "arguments": {"amount": 50, "to": "vendor-a"},
                            "aud": mcp_aud,
                            "nonce": mcp_nonce4,
                            "channel_binding_hex": mcp_cb_hex,
                            "root_c0_hex": p4["root_c0_hex"],
                            "nullifier_hex": p4["nullifier_hex"],
                            "proof": p4["proof"],
                            "agent_signature_b64url": p4["agent_signature_b64url"],
                            "delegation_depth": 1,
                        }
                    ).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                )
                assert st_sib_call == 200
                j4 = json.loads(r_sib_call.decode("utf-8"))
                assert j4["tool_result"]["execution_count"] == 2
                log_step(
                    "TEST-9",
                    f"MCP Guard (live TCP): ok=200 (count=1, 271B), replay=401, arg_mutation=401, decoy=401, sibling=200 (count=2)",
                    ms_mc1 + ms_call1 + ms_rep_mcp + ms_sib_call,
                )
            finally:
                terminate_proc(proc_mcp)

            total_ms = (time.perf_counter() - suite_t0) * 1000.0
            print(f"\nALL 9 BLACK-BOX MULTI-PROCESS E2E TESTS PASSED in {total_ms:.2f} ms.", flush=True)
            return 0
        finally:
            terminate_proc(proc_a)
            terminate_proc(proc_b)


if __name__ == "__main__":
    sys.exit(main())
