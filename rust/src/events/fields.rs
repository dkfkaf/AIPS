//! Schema v1 fields for Flow and TCP reassembly events.

use serde::Serialize;

use crate::engine::StreamSummary;
use crate::flow::{FlowDirectionStats, FlowSnapshot, TcpFlowState};
use crate::reassembly::{ReassemblyIssue, ReassemblyIssues};

impl Serialize for ReassemblyIssues {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.iter().map(ReassemblyIssue::as_str))
    }
}

#[derive(Serialize)]
struct EndedStreamFields<'a> {
    direction: &'static str,
    #[serde(flatten)]
    stream: &'a StreamSummary,
}

#[derive(Serialize)]
pub(super) struct FlowFields<'a> {
    reason: &'a str,
    first_seen_us: i64,
    last_seen_us: i64,
    fwd: &'a FlowDirectionStats,
    bwd: &'a FlowDirectionStats,
    tcp_state: Option<TcpFlowState>,
    // Created flows omit this field. Ended flows include it even without TCP streams.
    #[serde(skip_serializing_if = "Option::is_none")]
    reassembly: Option<Vec<EndedStreamFields<'a>>>,
}

impl<'a> FlowFields<'a> {
    pub(super) fn new(
        flow: &'a FlowSnapshot,
        reason: &'a str,
        streams: Option<&'a [Option<StreamSummary>; 2]>,
    ) -> Self {
        Self {
            reason,
            first_seen_us: flow.first_seen_us,
            last_seen_us: flow.last_seen_us,
            fwd: &flow.fwd,
            bwd: &flow.bwd,
            tcp_state: flow.tcp_state,
            reassembly: streams.map(|streams| {
                streams
                    .iter()
                    .flatten()
                    .map(|stream| EndedStreamFields {
                        direction: stream.direction.as_str(),
                        stream,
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
    stream: &'a StreamSummary,
}

impl<'a> ReassemblyWarningFields<'a> {
    pub(super) fn new(stream: &'a StreamSummary, reason: &'a str, resolved: bool) -> Self {
        Self {
            reason,
            severity: if resolved { "info" } else { "warning" },
            resolved,
            stream,
        }
    }
}
