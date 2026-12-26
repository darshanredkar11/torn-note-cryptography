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
| `TORN_WAL_DIR` | Where spent notes are stored. Use a disk that survives restarts |
| `TORN_ENROLLMENT_TTL_HOURS` | How long a device's enrollment lasts. 24 by default |

Secrets can also be files of the same name in the folder set by `TORN_SECRETS_DIR`. There is a Helm chart in `products/passwordless-sidecar/src/deploy/helm`.

## Keep the disks

Each server remembers the notes it confirmed. If one loses its disk and rejoins, it could confirm a note it had already seen. After losing a disk, enroll devices again.

## Days don't pass by themselves

A server starts at the latest day it finds on its disk, and stays there. Limits per day and expiry apply only as far as devices move forward, which they can do by at most the window, five days, until the next restart. If you need days to follow the clock, wait for that to be built.

## Watch it

- `GET /healthz` says the process is up.
- `GET /readyz` says it has caught up with the others and can take logins.
- `GET /metrics` gives Prometheus metrics, with the admin token or `TORN_METRICS_TOKEN`.

Traffic between servers is authenticated but not encrypted. Keep it on a private network.
