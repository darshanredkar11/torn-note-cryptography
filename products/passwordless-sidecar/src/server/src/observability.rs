use std::collections::VecDeque;

use serde::{Deserialize, Serialize};

pub const MAX_SIEM_BUFFER: usize = 2_048;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiemEvent {
    pub seq: u64,
    pub ts_ms: u64,
    pub tenant_id: String,
    pub event_type: String,
    pub leaf_index: Option<usize>,
    pub psi_t_hex: String,
    pub summary: String,
}

#[derive(Debug, Default)]
pub struct SiemExporter {
    next_seq: u64,
    events: VecDeque<SiemEvent>,
}

impl SiemExporter {
    pub fn emit(
        &mut self,
        ts_ms: u64,
        tenant_id: impl Into<String>,
        event_type: impl Into<String>,
        leaf_index: Option<usize>,
        psi_t: &[u8; 32],
        summary: impl Into<String>,
    ) -> SiemEvent {
        self.next_seq += 1;
        let ev = SiemEvent {
            seq: self.next_seq,
            ts_ms,
            tenant_id: tenant_id.into(),
            event_type: event_type.into(),
            leaf_index,
            psi_t_hex: hex::encode(psi_t),
            summary: summary.into(),
        };
        self.events.push_back(ev.clone());
        while self.events.len() > MAX_SIEM_BUFFER {
            self.events.pop_front();
        }
        ev
    }

    pub fn events(&self) -> Vec<SiemEvent> {
        self.events.iter().cloned().collect()
    }

    pub fn to_ndjson(&self) -> String {
        let mut out = String::new();
        for ev in &self.events {
            if let Ok(line) = serde_json::to_string(ev) {
                out.push_str(&line);
                out.push('\n');
            }
        }
        out
    }
}

#[derive(Debug, Clone)]
pub struct TenantMetricSample {
    pub tenant_id: String,
    pub transitions_real: u64,
    pub transitions_shadow: u64,
    pub surgical_decoys_active: usize,
    pub mesh_psi_synced: u8,
    pub mesh_hydration_ms: u64,
    pub epoch_evictions_total: u64,
}

/// Escape Prometheus text-format label values (`\`, `"`, and `\n`) per OpenMetrics/Prometheus spec (`GAP-023`).
pub fn escape_prom_label(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => {}
            other => out.push(other),
        }
    }
    out
}

pub fn render_prometheus_metrics(samples: &[TenantMetricSample]) -> String {
    let mut out = String::new();
    out.push_str("# HELP klein_transitions_total Total Klein Bottle state machine transitions partitioned by orientation and tenant.\n");
    out.push_str("# TYPE klein_transitions_total counter\n");
    for s in samples {
        let tid = escape_prom_label(&s.tenant_id);
        out.push_str(&format!(
            "klein_transitions_total{{orientation=\"real\",tenant=\"{}\"}} {}\n",
            tid, s.transitions_real
        ));
        out.push_str(&format!(
            "klein_transitions_total{{orientation=\"shadow\",tenant=\"{}\"}} {}\n",
            tid, s.transitions_shadow
        ));
    }

    out.push_str("# HELP surgical_decoys_active Active surgical leaf decoys retained in bounded epoch buckets.\n");
    out.push_str("# TYPE surgical_decoys_active gauge\n");
    for s in samples {
        let tid = escape_prom_label(&s.tenant_id);
        out.push_str(&format!(
            "surgical_decoys_active{{tenant=\"{}\"}} {}\n",
            tid, s.surgical_decoys_active
        ));
    }

    out.push_str("# HELP mesh_psi_synced Whether tenant Entangled State-Vector Psi_t is hydrated and converged (1=yes, 0=no).\n");
    out.push_str("# TYPE mesh_psi_synced gauge\n");
    for s in samples {
        let tid = escape_prom_label(&s.tenant_id);
        out.push_str(&format!(
            "mesh_psi_synced{{tenant=\"{}\"}} {}\n",
            tid, s.mesh_psi_synced
        ));
    }

    out.push_str("# HELP mesh_hydration_ms Duration in milliseconds of the last 1-RTT mesh hydration.\n");
    out.push_str("# TYPE mesh_hydration_ms gauge\n");
    for s in samples {
        let tid = escape_prom_label(&s.tenant_id);
        out.push_str(&format!(
            "mesh_hydration_ms{{tenant=\"{}\"}} {}\n",
            tid, s.mesh_hydration_ms
        ));
    }

    out.push_str("# HELP epoch_evictions_total Cumulative expired nullifier and surgical decoy entries evicted.\n");
    out.push_str("# TYPE epoch_evictions_total counter\n");
    for s in samples {
        let tid = escape_prom_label(&s.tenant_id);
        out.push_str(&format!(
            "epoch_evictions_total{{tenant=\"{}\"}} {}\n",
            tid, s.epoch_evictions_total
        ));
    }

    out
}
