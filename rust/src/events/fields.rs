//! Schema v1 fields for Flow and TCP reassembly events.

use serde::Serialize;

use crate::engine::StreamSummary;
use crate::flow::{FlowDirectionStats, FlowSnapshot, TcpFlowState};
use crate::reassembly::{ReassemblyIssue, ReassemblyIssues};

pub(super) fn issue_names(issues: ReassemblyIssues) -> Vec<&'static str> {
    issues.iter().map(ReassemblyIssue::as_str).collect()
}

#[derive(Serialize)]
struct DirectionFields {
    packets: u64,
    bytes: u64,
    iat_sum_us: u64,
    iat_samples: u64,
    syn: u64,
    ack: u64,
    fin: u64,
    rst: u64,
    psh: u64,
}

impl From<&FlowDirectionStats> for DirectionFields {
    fn from(stats: &FlowDirectionStats) -> Self {
        Self {
            packets: stats.packets,
            bytes: stats.bytes,
            iat_sum_us: stats.iat_sum_us,
            iat_samples: stats.iat_samples,
            syn: stats.syn_count,
            ack: stats.ack_count,
            fin: stats.fin_count,
            rst: stats.rst_count,
            psh: stats.psh_count,
        }
    }
}

#[derive(Serialize)]
struct StreamFields {
    bytes: usize,
    new_bytes: usize,
    pending_bytes: usize,
    fin_seen: bool,
    closed: bool,
    issues: Vec<&'static str>,
}

impl From<&StreamSummary> for StreamFields {
    fn from(stream: &StreamSummary) -> Self {
        Self {
            bytes: stream.bytes,
            new_bytes: stream.new_bytes,
            pending_bytes: stream.pending_bytes,
            fin_seen: stream.fin_seen,
            closed: stream.closed,
            issues: issue_names(stream.issues),
        }
    }
}

#[derive(Serialize)]
struct EndedStreamFields {
    direction: &'static str,
    #[serde(flatten)]
    stream: StreamFields,
}

#[derive(Serialize)]
pub(super) struct FlowFields<'a> {
    reason: &'a str,
    first_seen_us: i64,
    last_seen_us: i64,
    fwd: DirectionFields,
    bwd: DirectionFields,
    tcp_state: Option<&'static str>,
    // Created flows omit this field. Ended flows include it even without TCP streams.
    #[serde(skip_serializing_if = "Option::is_none")]
    reassembly: Option<Vec<EndedStreamFields>>,
}

impl<'a> FlowFields<'a> {
    pub(super) fn new(
        flow: &FlowSnapshot,
        reason: &'a str,
        streams: Option<&[Option<StreamSummary>; 2]>,
    ) -> Self {
        Self {
            reason,
            first_seen_us: flow.first_seen_us,
            last_seen_us: flow.last_seen_us,
            fwd: DirectionFields::from(&flow.fwd),
            bwd: DirectionFields::from(&flow.bwd),
            tcp_state: flow.tcp_state.map(tcp_state_name),
            reassembly: streams.map(|streams| {
                streams
                    .iter()
                    .flatten()
                    .map(|stream| EndedStreamFields {
                        direction: stream.direction.as_str(),
                        stream: StreamFields::from(stream),
                    })
                    .collect()
            }),
        }
    }
}

#[derive(Serialize)]
pub(super) struct ReassemblyWarningFields<'a> {
    reason: &'a str,
    severity: &'static str,
    resolved: bool,
    #[serde(flatten)]
    stream: StreamFields,
}

impl<'a> ReassemblyWarningFields<'a> {
    pub(super) fn new(stream: &StreamSummary, reason: &'a str, resolved: bool) -> Self {
        Self {
            reason,
            severity: if resolved { "info" } else { "warning" },
            resolved,
            stream: StreamFields::from(stream),
        }
    }
}

fn tcp_state_name(state: TcpFlowState) -> &'static str {
    match state {
        TcpFlowState::Observed => "observed",
        TcpFlowState::SynSeen => "syn_seen",
        TcpFlowState::Established => "established",
        TcpFlowState::Closing => "closing",
        TcpFlowState::Closed => "closed",
        TcpFlowState::Reset => "reset",
    }
}
