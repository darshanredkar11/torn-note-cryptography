# SRE & Incident Response Playbook (`v1.0.0` GA)

This runbook documents production observability (`Prometheus` + `SIEM`) and **bounded-window surgical incident containment** when an employee laptop, mobile device, or single delegated leaf is compromised.

---

## 1. Prometheus Metrics Reference (`GET /metrics`, Authenticated)

`GET /metrics` requires `Authorization: Bearer $TORN_METRICS_TOKEN` (or `$TORN_ADMIN_TOKEN`), returning `401 Unauthorized` otherwise, and escapes all Prometheus label values (`\`, `"`, `\n`).

| Metric Name | Type | Labels | Meaning & Normal Baseline |
|---|---|---|---|
| `klein_transitions_total` | Counter | `orientation="real\|shadow"`, `tenant` | Tracks `+1` legitimate exchanges vs `-1` bot/tamper twists |
| `surgical_decoys_active` | Gauge | `tenant` | Active decoyed `LeafAddress` entries in bounded $O(\text{window})$ buckets |
| `mesh_psi_synced` | Gauge | `tenant` | `1` when replica $\Psi_t$ matches peer window; `0` blocks `/readyz` (`503`) |
| `mesh_hydration_ms` | Gauge | `tenant` | Last 1-RTT cold hydration duration (`50.899 ms` benchmark for `3` epochs) |
| `epoch_evictions_total` | Counter | `tenant` | Cumulative expired nullifiers and decoys pruned by epoch rollover |

### Recommended PromQL Alerts

```promql
# Page if any replica fails readiness / Psi_t sync for > 30s
min(mesh_psi_synced) == 0

# Warn on elevated automated bot / tampering wave trapped on shadow manifold
rate(klein_transitions_total{orientation="shadow"}[1m]) > 25

# Track sustained shadow-to-real ratio per tenant
sum by (tenant) (rate(klein_transitions_total{orientation="shadow"}[5m]))
```

---

## 2. Consuming Structured `TrustLog` SIEM Events (`GET /admin/v1/siem`)

Every `KleinBottleStateMachine` Neck self-intersection (`depth >= D_neck = 4`) and every SRE surgical decoy injection emits a JSON record:

```json
{
  "seq": 42,
  "ts_ms": 1795000000235,
  "tenant_id": "acme",
  "event_type": "surgical_decoy",
  "leaf_index": null,
  "psi_t_hex": "9c3a...8f12",
  "summary": "SRE surgical decoy applied to leaf 7b1e... at epoch 1"
}
```

Ingest `/admin/v1/siem` (authenticated via `Authorization: Bearer $TORN_ADMIN_TOKEN`) into Splunk, Datadog, or Chronicle:
- `event_type == "klein_trap_neck"`: An attacker or bot repeatedly stepped a shadow token through depth `4`; its event was logged to `TrustLog` (`RevocationDeltaFilter` adds `claimed_c0` **only** when cryptographic issuer provenance verified prior to the post-provenance fault, protecting honest victim `C_0` roots from 4-probe DoS).
- `event_type == "surgical_decoy"`: An SRE or automated SOAR pipeline surgically poisoned a single compromised leaf.

---

## 3. Incident Response: Bounded-Window Surgical Leaf Decoy (Zero Collateral Damage)

**Scenario:** An engineer's laptop or an automated service's leaf token `leaf_idx = 42` for `route_scope = "/v1/oauth/token"` on tenant `"acme"` is reported stolen—while 9,999 healthy colleagues share the same organizational root batch $C_0$.

**Do NOT revoke $C_0$ globally.** Run a surgical decoy injection instead:

```sh
curl -sS -X POST https://auth-edge.internal:8080/admin/v1/decoy-leaf \
  -H "Authorization: Bearer $TORN_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "tenant_id": "acme",
    "aud": "https://idp.acme.example",
    "route_scope": "/v1/oauth/token",
    "leaf_idx": 42,
    "epoch_t": 1
  }'
```

**Two limits to know first:**
- The address does not include $C_0$. If devices were enrolled one by one, each has its own $C_0$, and this blocks leaf `42` of **every** device for that epoch.
- Decoys and automatic revocations are kept in memory. After a restart they come back only from another running node, so apply them again.

**What happens automatically:**
1. **`SurgicalDecoyTable` marks ONLY `LeafAddress(aud, route_scope, epoch_t, leaf_idx)`:** Healthy sibling leaves under the same $C_0$ continue authenticating cleanly (`9/9` siblings pass on $\sigma = +1` in Gate R3).
2. **Immediate 1-RTT Mesh Sync:** $\Psi_t$ flips for `acme` and propagates to peers in 1 RTT (`~33.9 ms` even across `1,000` diffs), while leaving other tenants (`"globex"`) untouched.
3. **Silent Klein Absorption:** When the attacker attempts to redeem leaf `42`, `torn-note-server` writes **`0` records to `NullifierRegistry`** and silently traps them in an HTTP `200 OK` $\sigma = -1$ shadow labyrinth.
4. **Automatic Memory Eviction:** Once `epoch_t` ages out past `[t_now - delta, t_now + delta]`, the decoy bucket evicts cleanly in $O(1)$ without leaving permanent CRL bloat.
