//! Cumulative Flow-v1 features. Only the emission anchors reset.
use crate::ai_protocol::{Features, Protocol, Request};
use crate::flow::FlowSnapshot;
use crate::packet::TransportProtocol;

fn mean(sum: u64, samples: u64) -> f64 {
    if samples == 0 {
        0.0
    } else {
        sum as f64 / samples as f64
    }
}

impl From<&FlowSnapshot> for Features {
    fn from(flow: &FlowSnapshot) -> Self {
        let (f, b) = (flow.fwd, flow.bwd);
        let micros = (flow.last_seen_us - flow.first_seen_us) as f64;
        let seconds = (micros / 1_000_000.0).max(1e-6);
        Self {
            duration_ms: micros / 1000.0,
            fwd_packets: f.packets,
            bwd_packets: b.packets,
            fwd_bytes: f.bytes,
            bwd_bytes: b.bytes,
            fwd_pkt_len_mean: mean(f.bytes, f.packets),
            bwd_pkt_len_mean: mean(b.bytes, b.packets),
            fwd_iat_mean_ms: mean(f.iat_sum_us, f.iat_samples) / 1000.0,
            bwd_iat_mean_ms: mean(b.iat_sum_us, b.iat_samples) / 1000.0,
            syn_count: f.syn_count + b.syn_count,
            ack_count: f.ack_count + b.ack_count,
            fin_count: f.fin_count + b.fin_count,
            rst_count: f.rst_count + b.rst_count,
            psh_count: f.psh_count + b.psh_count,
            packets_per_second: (f.packets + b.packets) as f64 / seconds,
            bytes_per_second: (f.bytes as f64 + b.bytes as f64) / seconds,
        }
    }
}

#[derive(Default)]
pub struct Schedule {
    anchor: Option<i64>,
    last_count: u64,
    pub snapshots: u64,
}

#[derive(Clone, Copy, Debug, serde::Serialize)]
pub struct Stamp {
    pub flow_id: u64,
    pub snapshot_id: u64,
    pub observed_at_us: i64,
    pub emitted_at_us: i64,
    pub trigger: &'static str,
}

impl Schedule {
    pub fn observe(&mut self, flow: &FlowSnapshot, watermark: i64, closing: bool) -> Option<Stamp> {
        let count = flow.fwd.packets + flow.bwd.packets;
        let anchor = self.anchor.get_or_insert(flow.last_seen_us);
        let trigger = match (
            flow.last_seen_us - *anchor >= 2_000_000,
            count - self.last_count >= 20,
        ) {
            (true, true) => "time_and_packets",
            (true, false) => "time",
            (false, true) => "packets",
            _ if closing && count != self.last_count => "final",
            _ => return None,
        };
        *anchor = flow.last_seen_us;
        self.last_count = count;
        self.snapshots += 1;
        Some(Stamp {
            flow_id: flow.flow_id,
            snapshot_id: self.snapshots,
            observed_at_us: flow.last_seen_us,
            emitted_at_us: watermark,
            trigger,
        })
    }
}

impl Stamp {
    pub fn request(self, flow: &FlowSnapshot, request_id: String) -> Request {
        Request {
            schema_version: "1.0".into(),
            feature_schema: "flow-v1".into(),
            request_id,
            flow_id: format!("flow-{}", self.flow_id),
            snapshot_id: self.snapshot_id,
            captured_at_ms: (self.observed_at_us / 1000) as u64,
            protocol: match flow.key.protocol {
                TransportProtocol::Tcp => Protocol::Tcp,
                TransportProtocol::Udp => Protocol::Udp,
            },
            features: Features::from(flow),
        }
    }
}
