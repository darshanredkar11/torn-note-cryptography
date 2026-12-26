# DevOps & Platform Deployment Guide (`v1.0.0` GA)

This guide covers building, containerizing, configuring, scaling, and rotating keys on **`torn-note-server`** with zero external consensus clusters (no Kafka, etcd, or ZooKeeper required).

---

## 1. Building the Release Binary

From [`rust/`](../../rust/):

```sh
cd rust
cargo build --offline --locked --release --bin torn-note-server
# Binary output: rust/target/release/torn-note-server
```

Runtime environment variables (matching `deploy/helm/torn-note-server/values.yaml` & `deployment.yaml`):

| Variable | Default / Required | Purpose |
|---|---|---|
| `TORN_BIND_ADDR` | `127.0.0.1:8080` | TCP listener address (set `0.0.0.0:8080` inside containers) |
| `TORN_SECRETS_DIR` | *(required in prod unless `--dev-ephemeral`)* | Directory holding Vault/CSI secret files (`admin_token`, `rp_secret`, `k_trap`, `mesh_secret`, `metrics_token`); `torn-note-server` fails closed if missing without `--dev-ephemeral` |
| `TORN_ADMIN_TOKEN` / `TORN_RP_SECRET` | *(or file in `TORN_SECRETS_DIR`)* | Bearer auth for `/admin/v1/*` and RP RFC 7662 `/v1/oauth/introspect` |
| `TORN_METRICS_TOKEN` | *(defaults to `TORN_ADMIN_TOKEN`)* | Bearer auth protecting `GET /metrics` (`401` if unauthenticated) |
| `TORN_WAL_DIR` | *(required in prod; `/var/lib/torn-note/wal` in Helm)* | Persistent `ShardWal` directory, revocations and this node's own key. Never share it between nodes (requires writable volume under `readOnlyRootFilesystem: true`) |
| `TORN_MESH_HEADLESS_SRV` / `TORN_MESH_PEERS` | *(optional)* | Kubernetes Headless SRV record (`_mesh._tcp...`) or comma-separated `host:port` peers for live TCP 1-RTT hydration |
| `TORN_MESH_NODE_KEYS` | *(optional, recommended)* | Comma-separated public keys of all nodes, printed by each at startup. Without it, anyone holding the mesh secret can act as a node |
| `TORN_NODE_SEED_HEX` | *(made on first start, kept in `TORN_WAL_DIR`)* | Seed of this node's own key. Different on every node |
| `TORN_WINDOW_DELTA` | `5` | Active epoch window half-width $\Delta$ (`[t_now - delta, t_now + delta]`) |
| `TORN_PADDER_FLOOR_US` | `6000` | Default `ConstantTimeTwistPadder` floor (`6,000 µs`; disable only with explicit `--disable-padder`) |
| `TORN_MAX_CONCURRENT_REQUESTS` | `256` | Bounded in-flight connection cap (`503 Retry-After: 1` above cap) |

---

## 2. Kubernetes Deployment Manifest (Liveness vs. Hydration Readiness)

Notice the strict separation between `/healthz` and `/readyz`:
- **`livenessProbe` (`/healthz`):** Returns `200 OK` immediately when the HTTP server loop is alive.
- **`readinessProbe` (`/readyz`):** Returns **`503 Service Unavailable`** until the replica finishes 1-RTT $\Psi_t$ mesh hydration from a live peer across `[t_now - delta, t_now + delta]`, guaranteeing a new pod NEVER accepts traffic with stale nullifier state.

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: torn-note-server
spec:
  replicas: 3
  selector:
    matchLabels:
      app: torn-note-server
  template:
    metadata:
      labels:
        app: torn-note-server
      annotations:
        prometheus.io/scrape: "true"
        prometheus.io/path: "/metrics"
        prometheus.io/port: "8080"
    spec:
      containers:
        - name: torn-note-server
          image: ghcr.io/your-org/torn-note-server:1.0.0
          ports:
            - containerPort: 8080
          env:
            - name: TORN_BIND_ADDR
              value: "0.0.0.0:8080"
            - name: TORN_SECRETS_DIR
              value: "/var/run/secrets/torn-note"
            - name: TORN_WAL_DIR
              value: "/var/lib/torn-note/wal"
            - name: TORN_MESH_HEADLESS_SRV
              value: "_mesh._tcp.torn-note-headless.auth.svc.cluster.local"
            - name: TORN_WINDOW_DELTA
              value: "5"
            - name: TORN_PADDER_FLOOR_US
              value: "6000"
            - name: TORN_MAX_CONCURRENT_REQUESTS
              value: "256"
          livenessProbe:
            httpGet:
              path: /healthz
              port: 8080
            initialDelaySeconds: 2
            periodSeconds: 10
          readinessProbe:
            httpGet:
              path: /readyz
              port: 8080
            initialDelaySeconds: 1
            periodSeconds: 3
          resources:
            requests:
              cpu: "250m"
              memory: "64Mi"
            limits:
              memory: "256Mi"
```

---

## 3. Reverse Proxy / Ingress Configuration Notes

1. **HTTP Body Size:** Set client body cap to `1m` (`1 MiB` strict enforcement in `torn-note-adapter`, `MAX_ADAPTER_BODY_BYTES = 1_048_576`) so `POST /v1/oauth/token` passes folded COSE VPs (about `470 KB`, or `630 KB` as base64url) cleanly.
2. **Tenant Routing:** Forward the tenant header `X-Tenant-Id` (validated `[a-zA-Z0-9_-]{1,64}`) or rely on `default_tenant`. Every `TenantContext` runs its own isolated `Mutex<TenantContext>`, `NullifierRegistry` (backed by `TORN_WAL_DIR`), `SurgicalDecoyTable`, `EpochWindow`, `TrustLog`, and `KeyRing`.
3. **Never Cache Token / Challenge Responses:** Preserve `Cache-Control: no-store` on `/v1/auth/challenge`, `/v1/oauth/token`, and `/v1/oauth/introspect`. Only C2SP Merkle tiles (`TrustLog`) and JWKS documents are CDN-cacheable.

---

## 4. Zero-Downtime `K_trap` & Issuer Key Rotation

`TenantContext::rotate_k_trap` and `KeyRing::rotate_issuer_keys` maintain up to `4` overlapping prior keys alongside the active key:
1. Rotate `K_trap` (`kid-v1` $\to$ `kid-v2`) in place: newly exchanged tokens use `kid-v2`; in-flight sessions issued before rotation still validate cleanly on `/v1/oauth/introspect` via `introspect_token_with_key_fallback`.
2. Rotate issuer keys (`/.well-known/jwks.json` + `/.well-known/jwks-pqc.json`): both active and non-retired previous `kid`s remain published during the `expires_in = 300s` overlap window before retiring the oldest `kid`.
