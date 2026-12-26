# Several servers

This page is about `torn-note-server`, the part that checks notes. The app doesn't use it: its notes are torn in two, and one server holds the other halves. Read on if you run the note server [behind your own login](integrate.html) and want it to survive a machine failing.

## How servers agree

If two servers each accepted the same note at the same moment, it would have been used twice. So before accepting a note, a server asks the others to record it. The note counts only if more than half of all servers confirm they had never seen it.

| Servers | Can lose |
|---|---|
| 1 | None |
| 2 | None. One failure stops all logins |
| 3 | 1 |
| 5 | 2 |

Use an odd number, three or more. When too few servers are reachable, logins are refused.

If someone races one note across every server at once, the votes can split. The note is then used up and nobody gets in. The device carries on with its next note.

## Settings

All servers share the same secrets and list each other.

```sh
TORN_BIND_ADDR=0.0.0.0:8080
TORN_MESH_PEERS=10.0.0.2:8080,10.0.0.3:8080
TORN_CLUSTER_SIZE=3
TORN_WAL_DIR=/var/lib/torn-note
```

| Variable | Meaning |
|---|---|
| `TORN_ADMIN_TOKEN`, `TORN_RP_SECRET` | Passwords for enrolling devices and checking tokens |
| `TORN_MASTER_SEED_HEX`, `TORN_K_TRAP_HEX` | 32 random bytes each, in hex |
| `TORN_HW_GATE_PK_HEX` | An Ed25519 public key. Devices use the key certified at enrollment instead, but the setting must be present |
| `TORN_CLUSTER_SIZE` | Total number of servers, including this one |
| `TORN_WAL_DIR` | Where spent notes, revoked devices and the server's own key are kept. Required. Use a disk that survives restarts, one per server |
| `TORN_MESH_NODE_KEYS` | The public keys of all servers, separated by commas |
| `TORN_ENROLLMENT_TTL_HOURS` | How long a device's enrollment lasts. 24 by default |

Secrets can also be files of the same name in the folder set by `TORN_SECRETS_DIR`. There is a Helm chart in `products/passwordless-sidecar/src/deploy/helm`.

## Give each server its own identity

Each server makes its own key on first start and prints the public half:

```
this node's public key: 3f9c…
```

Collect the keys, set `TORN_MESH_NODE_KEYS` to all of them on every server, and restart. From then on a server accepts messages and votes only from those keys. Without the list, anyone who steals the shared secret can pose as a server.

## Revoking a device

When one server catches a cloned device it tells the others at once. A server that was unreachable learns it when it reconnects, and revocations survive restarts.

## What the servers still share

All servers derive the issuing key and the four witness keys from the same `TORN_MASTER_SEED_HEX`. So one stolen server is enough to issue false credentials, and the witnesses are not independent of each other. Treat the cluster as one operator's machines. Separate issuer and witness organisations are part of the design, but are not built yet.

## Keep the disks

Each server remembers the notes it confirmed. If one loses its disk and rejoins, it could confirm a note it had already seen. After losing a disk, enroll devices again.

## Days don't pass by themselves

A server starts at the latest day it finds on its disk, and stays there. Limits per day and expiry apply only as far as devices move forward, which they can do by at most the window, five days, until the next restart. If you need days to follow the clock, wait for that to be built.

## Watch it

- `GET /healthz` says the process is up.
- `GET /readyz` says it has caught up with the others and can take logins.
- `GET /metrics` gives Prometheus metrics, with the admin token or `TORN_METRICS_TOKEN`.

Requests and answers between servers are authenticated but not encrypted. Keep it on a private network.
