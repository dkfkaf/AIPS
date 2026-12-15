//! Owned inspection results shared by the capture and publication paths.

use std::error::Error;

use crate::flow::{
    FlowDirection, FlowObservation, FlowSnapshot, FlowTable, FlowTableConfig, FlowTableStats,
};
use crate::packet::{
    PacketEnvelope, ParseError, ParsedPacket, TcpMetadata, TransportProtocol, parse_packet,
};
use crate::reassembly::{
    ReassemblyEnd, ReassemblyIssues, ReassemblyUpdate, TcpReassembler, TcpReassemblyConfig,
    TcpReassemblyStats,
};
use crate::rules::{DetectionDecision, RuleEngine, RuleEngineConfig, RuleEngineStats, RuleSet};

#[derive(Clone, Copy, Debug)]
pub struct PacketMetadata {
    pub captured_at_us: i64,
    pub src_ip: u32,
    pub dst_ip: u32,
    pub src_port: u16,
    pub dst_port: u16,
    pub ip_total_length: u16,
    pub ip_header_bytes: usize,
    pub transport_header_bytes: usize,
    pub payload_bytes: usize,
    pub protocol: TransportProtocol,
    pub tcp: Option<TcpMetadata>,
}

impl From<&ParsedPacket<'_>> for PacketMetadata {
    fn from(packet: &ParsedPacket<'_>) -> Self {
        Self {
            captured_at_us: packet.captured_at_us,
            src_ip: packet.src_ip,
            dst_ip: packet.dst_ip,
            src_port: packet.src_port,
            dst_port: packet.dst_port,
            ip_total_length: packet.ip_total_length,
            ip_header_bytes: packet.ip_header_bytes,
            transport_header_bytes: packet.transport_header_bytes,
            payload_bytes: packet.payload.len(),
            protocol: packet.protocol,
            tcp: packet.tcp,
        }
    }
}

/// Shared JSONL stream fields. The enclosing event supplies its own flow and direction.
#[derive(Clone, Copy, Debug, serde::Serialize)]
pub struct StreamSummary {
    #[serde(skip)]
    pub flow_id: u64,
    #[serde(skip)]
    pub direction: FlowDirection,
    pub bytes: usize,
    pub new_bytes: usize,
    pub pending_bytes: usize,
    pub issues: ReassemblyIssues,
    #[serde(skip)]
    pub events: ReassemblyIssues,
    pub fin_seen: bool,
    pub closed: bool,
    #[serde(skip)]
    pub end: Option<ReassemblyEnd>,
}

impl From<&ReassemblyUpdate<'_>> for StreamSummary {
    fn from(update: &ReassemblyUpdate<'_>) -> Self {
        Self {
            flow_id: update.flow_id,
            direction: update.direction,
            bytes: update.contiguous_prefix.len(),
            new_bytes: update.newly_contiguous.len(),
            pending_bytes: update.pending_bytes,
            issues: update.issues,
            events: update.events,
            fin_seen: update.fin_seen,
            closed: update.closed,
            end: update.end,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FlowEndReason {
    Expired,
    Eof,
    Aborted,
    Stopped,
}

pub struct FlowEnd {
    pub flow: FlowSnapshot,
    pub reason: FlowEndReason,
    pub streams: [Option<StreamSummary>; 2],
}

pub struct ProcessingError {
    pub domain: &'static str,
    pub reason: &'static str,
    pub message: String,
}

pub struct PacketResult {
    pub packet_number: u64,
    pub captured_at_us: i64,
    pub captured_bytes: usize,
    pub watermark_us: i64,
    pub original_bytes: u32,
    pub rules_enabled: bool,
    pub packet: Option<PacketMetadata>,
    /// When a parsed packet lacks a flow, the table rejected it at capacity.
    pub flow: Option<FlowObservation>,
    pub reassembly: Option<StreamSummary>,
    pub decision: Option<DetectionDecision>,
    pub parse_error: Option<ParseError>,
    pub processing_error: Option<ProcessingError>,
    pub expired: Vec<FlowEnd>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EngineEnd {
    Eof,
    Aborted,
    Stopped,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct EngineStats {
    pub packets: u64,
    pub flows_peak_active: usize,
    pub parsed: u64,
    pub skipped: u64,
    pub processing_errors: u64,
    pub detections: u64,
    pub incomplete_directions: u64,
    pub flow: FlowTableStats,
    pub tcp: TcpReassemblyStats,
    pub rules: RuleEngineStats,
    pub watermark_us: Option<i64>,
    pub rules_enabled: bool,
    pub capture_complete: bool,
}

pub struct FinishResult {
    pub reason: EngineEnd,
    pub stats: EngineStats,
    pub flows: Vec<FlowEnd>,
}

pub struct EngineConfig {
    pub flows: FlowTableConfig,
    pub tcp_stream_bytes: usize,
    pub tcp_memory_bytes: usize,
    pub rule_state_bytes: usize,
}

pub struct Engine {
    flows: FlowTable,
    reassembler: TcpReassembler,
    detector: Option<RuleEngine>,
    counters: EngineStats,
    end: Option<EngineEnd>,
}

impl Engine {
    pub fn new(config: EngineConfig, rules: Option<RuleSet>) -> Result<Self, Box<dyn Error>> {
        let flows = FlowTable::new(config.flows)?;
        let reassembler = TcpReassembler::new(TcpReassemblyConfig {
            stream_bytes: config.tcp_stream_bytes,
            memory_bytes: config.tcp_memory_bytes,
            max_flows: config.flows.max_entries,
        })?;
        if config.rule_state_bytes == 0 {
            return Err("Rule state memory limit must be positive.".into());
        }
        let detector = rules
            .map(|rules| {
                RuleEngine::new(
                    rules,
                    RuleEngineConfig {
                        max_flows: config.flows.max_entries,
                        state_bytes: config.rule_state_bytes,
                    },
                )
            })
            .transpose()?;
        Ok(Self {
            flows,
            reassembler,
            counters: EngineStats::default(),
            detector,
            end: None,
        })
    }

    pub fn with_growing_tcp(mut self) -> Self {
        self.reassembler = self.reassembler.with_growing_buffers();
        self
    }

    pub fn inspect(
        &mut self,
        envelope: PacketEnvelope<'_>,
    ) -> Result<PacketResult, Box<dyn Error>> {
        if self.end.is_some() || self.counters.processing_errors != 0 {
            return Err("Cannot inspect after finish or a fatal processing error.".into());
        }
        if envelope.captured_at_us < 0 {
            return Err("Capture timestamp must be nonnegative.".into());
        }
        self.counters.packets += 1;
        let captured_at_us = envelope.captured_at_us;
        let watermark_us = self
            .counters
            .watermark_us
            .map_or(captured_at_us, |old| old.max(captured_at_us));
        self.counters.watermark_us = Some(watermark_us);
        let mut result = PacketResult {
            packet_number: self.counters.packets,
            captured_at_us,
            captured_bytes: envelope.bytes.len(),
            watermark_us,
            original_bytes: envelope.original_length,
            rules_enabled: self.detector.is_some(),
            packet: None,
            flow: None,
            reassembly: None,
            decision: None,
            parse_error: None,
            processing_error: None,
            expired: Vec::new(),
        };
        let mut expire = |flow: &FlowSnapshot| {
            result.expired.push(collect_end(
                &mut self.reassembler,
                &mut self.detector,
                &mut self.counters.incomplete_directions,
                *flow,
                FlowEndReason::Expired,
            ));
        };
        match parse_packet(envelope) {
            Ok(packet) => {
                self.counters.parsed += 1;
                result.packet = Some(PacketMetadata::from(&packet));
                result.flow = self.flows.observe(&packet, expire)?;
                if result.flow.as_ref().is_some_and(|flow| flow.created) {
                    self.counters.flows_peak_active = self
                        .counters
                        .flows_peak_active
                        .max(self.flows.stats().active);
                }
                let stream = match (&result.flow, packet.protocol) {
                    (Some(flow), TransportProtocol::Tcp) => {
                        Some(self.reassembler.observe(flow, &packet)?)
                    }
                    _ => None,
                };
                result.reassembly = stream.as_ref().map(StreamSummary::from);
                if let Some(detector) = &mut self.detector {
                    match detector.evaluate(&packet, result.flow.as_ref(), stream.as_ref()) {
                        Ok(decision) => {
                            self.counters.detections += decision.detections().count() as u64;
                            result.decision = Some(decision);
                        }
                        Err(error) if error.is_state_limit() => {
                            self.counters.processing_errors += 1;
                            result.processing_error = Some(ProcessingError {
                                domain: "detection",
                                reason: "state_limit",
                                message: error.to_string(),
                            });
                        }
                        Err(error) => return Err(error.into()),
                    }
                }
            }
            Err(error) => {
                self.counters.skipped += 1;
                result.parse_error = Some(error);
                self.flows.expire(captured_at_us, &mut expire)?;
            }
        }
        result.expired.sort_unstable_by_key(|end| end.flow.flow_id);
        Ok(result)
    }

    pub fn finish(&mut self, reason: EngineEnd) -> FinishResult {
        let mut records = Vec::new();
        if self.end.is_none() {
            let reason = if self.counters.processing_errors != 0 {
                EngineEnd::Aborted
            } else {
                reason
            };
            let flow_reason = match reason {
                EngineEnd::Eof => FlowEndReason::Eof,
                EngineEnd::Aborted => FlowEndReason::Aborted,
                EngineEnd::Stopped => FlowEndReason::Stopped,
            };
            self.flows.visit(|flow| {
                records.push(collect_end(
                    &mut self.reassembler,
                    &mut self.detector,
                    &mut self.counters.incomplete_directions,
                    *flow,
                    flow_reason,
                ));
            });
            if let Some(detector) = &mut self.detector {
                detector.clear();
            }
            records.sort_unstable_by_key(|end| end.flow.flow_id);
            self.end = Some(reason);
        }
        FinishResult {
            reason: self.end.unwrap_or(reason),
            stats: self.stats(),
            flows: records,
        }
    }

    pub fn stats(&self) -> EngineStats {
        EngineStats {
            rules_enabled: self.detector.is_some(),
            capture_complete: self.end == Some(EngineEnd::Eof),
            flow: self.flows.stats(),
            tcp: self.reassembler.stats(),
            rules: self
                .detector
                .as_ref()
                .map_or_else(RuleEngineStats::default, RuleEngine::stats),
            ..self.counters
        }
    }
}

fn collect_end(
    reassembler: &mut TcpReassembler,
    detector: &mut Option<RuleEngine>,
    incomplete_directions: &mut u64,
    flow: FlowSnapshot,
    reason: FlowEndReason,
) -> FlowEnd {
    if let Some(detector) = detector {
        detector.forget_flow(flow.flow_id);
    }
    let stream_reason = if reason == FlowEndReason::Expired {
        ReassemblyEnd::IdleTimeout
    } else {
        ReassemblyEnd::CaptureEnd
    };
    let mut streams = enum_map::EnumMap::default();
    reassembler.finish_flow(flow.flow_id, stream_reason, |update| {
        *incomplete_directions += u64::from(!update.issues.is_empty());
        streams[update.direction] = Some(StreamSummary::from(&update));
    });
    FlowEnd {
        flow,
        reason,
        streams: streams.into_array(),
    }
}
