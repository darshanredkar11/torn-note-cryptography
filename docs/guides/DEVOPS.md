# DevOps & Platform Deployment Guide (`v0.6.0`)

This guide covers building, containerizing, configuring, scaling, and rotating keys on **`torn-note-server`** with zero downtime and zero external consensus clusters (no Kafka, etcd, or ZooKeeper required).

---

## 1. Building the Release Binary

From [`rust/`](../../rust/):

```sh
cd rust
cargo build --offline --release --bin torn-note-server
# Binary output: rust/target/release/torn-note-server
```

Runtime environment variables:

| Variable | Default | Purpose |
|---|---|---|
| `TORN_BIND_ADDR` | `127.0.0.1:8080` | TCP listener address (set `0.0.0.0:8080` inside containers) |
| `TORN_ADMIN_TOKEN` | *(required in prod)* | Bearer token guarding `POST /admin/v1/decoy-leaf` and `GET /admin/v1/siem` |
| `TORN_RP_SECRET` | *(required in prod)* | Shared secret / mTLS header authenticating trusted Resource Servers calling `/v1/oauth/introspect` |
| `TORN_WINDOW_DELTA` | `5` | Active epoch window half-width $\Delta$ (`[t_now - delta, t_now + delta]`) |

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
          image: ghcr.io/your-org/torn-note-server:0.6.0
          ports:
            - containerPort: 8080
          env:
            - name: TORN_BIND_ADDR
              value: "0.0.0.0:8080"
            - name: TORN_WINDOW_DELTA
              value: "5"
            - name: TORN_ADMIN_TOKEN
              valueFrom:
                secretKeyRef:
                  name: torn-note-secrets
                  key: admin-token
            - name: TORN_RP_SECRET
              valueFrom:
                secretKeyRef:
                  name: torn-note-secrets
                  key: rp-secret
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

1. **HTTP Body Size:** Set client body cap to `1m` (`512 KiB` strict enforcement in `torn-note-adapter`, `MAX_ADAPTER_BODY_BYTES = 524_288`) so `POST /v1/oauth/token` passes `91–181 KB` COSE VPs cleanly.
2. **Tenant Routing:** Forward the tenant header `X-Tenant-Id` (or inject at ingress per virtual host). Every `TenantContext` runs its own isolated `NullifierRegistry`, `SurgicalDecoyTable`, `EpochWindow`, `TrustLog`, and `KeyRing`.
3. **Never Cache Token / Challenge Responses:** Preserve `Cache-Control: no-store` on `/v1/auth/challenge`, `/v1/oauth/token`, and `/v1/oauth/introspect`. Only C2SP Merkle tiles (`TrustLog`) and JWKS documents are CDN-cacheable.

---

## 4. Zero-Downtime `K_trap` & Issuer Key Rotation

`TenantContext::rotate_k_trap` and `KeyRing::rotate_issuer_keys` maintain up to `4` overlapping prior keys alongside the active key:
1. Rotate `K_trap` (`kid-v1` $\to$ `kid-v2`) in place: newly exchanged tokens use `kid-v2`; in-flight sessions issued before rotation still validate cleanly on `/v1/oauth/introspect` via `introspect_token_with_key_fallback`.
2. Rotate issuer keys (`/.well-known/jwks.json` + `/.well-known/jwks-pqc.json`): both active and non-retired previous `kid`s remain published during the `expires_in = 300s` overlap window before retiring the oldest `kid`.
