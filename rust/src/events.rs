//! Synchronous JSONL publication for packet inspection and inline verdicts.

use std::fmt::Write as _;
use std::net::Ipv4Addr;

use serde_json::{Value, json};
use time::{OffsetDateTime, macros::format_description};

use crate::engine::{FinishResult, FlowEnd, FlowEndReason, PacketResult, StreamSummary};
use crate::flow::{FlowDirection, FlowEndpoint, FlowSnapshot};
use crate::live::CaptureStats;
use crate::nfqueue::{InlineReceipt, QueueStats, VerdictReason};
use crate::packet::TransportProtocol;
use crate::reassembly::ReassemblyIssue;
use crate::rules::{DetectionAction, RuleAction};

mod fields;
mod writer;

use fields::{FlowFields, ReassemblyWarningFields, issue_names};
pub use writer::{EventLogger, LogOpenError, LoggerStats, ignore_file_size_signal};

const MAX_MESSAGE_BYTES: usize = 4_096;
const FIRST_MICROS_OF_YEAR_10000: i64 = 253_402_300_800_000_000;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum CaptureMode {
    #[default]
    Pcap,
    Live,
    Inline,
}

impl CaptureMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pcap => "pcap",
            Self::Live => "live",
            Self::Inline => "inline",
        }
    }
}

pub struct LivePublication<'a> {
    pub interface: &'a str,
    /// A sample taken before closing an opened capture handle.
    pub capture: Option<&'a CaptureStats>,
    pub run_complete: bool,
    pub stop_reason: &'a str,
}

pub struct InlinePublication<'a> {
    pub queue_num: u32,
    pub queue: Option<&'a QueueStats>,
    pub run_complete: bool,
    pub stop_reason: &'a str,
}

#[derive(Clone, Copy, Default)]
struct Context {
    mode: CaptureMode,
    captured_at_us: Option<i64>,
    packet_number: Option<u64>,
    flow_id: Option<u64>,
    source: Option<FlowEndpoint>,
    destination: Option<FlowEndpoint>,
    protocol: Option<TransportProtocol>,
    direction: Option<FlowDirection>,
    enforced: bool,
}

struct Event<'a> {
    kind: &'static str,
    action: &'static str,
    context: Context,
    sid: Option<u32>,
    message: &'a str,
    fields: Value,
}

impl Event<'_> {
    fn new(kind: &'static str, action: &'static str, context: Context, fields: Value) -> Self {
        Self {
            kind,
            action,
            context,
            sid: None,
            message: "",
            fields,
        }
    }
}

fn timestamp(captured_at_us: i64) -> Option<String> {
    if !(0..FIRST_MICROS_OF_YEAR_10000).contains(&captured_at_us) {
        return None;
    }
    let utc = OffsetDateTime::from_unix_timestamp_nanos(i128::from(captured_at_us) * 1_000).ok()?;
    utc.format(format_description!(
        "[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:6]Z"
    ))
    .ok()
}

fn line_for(event: Event<'_>, id: u64) -> Option<String> {
    let context = event.context;
    if context.packet_number == Some(0)
        || context.flow_id == Some(0)
        || event.sid == Some(0)
        || (context.enforced
            && (context.mode != CaptureMode::Inline
                || event.kind != "verdict"
                || !matches!(event.action, "allow" | "drop")))
    {
        return None;
    }
    let timestamp = context.captured_at_us.and_then(timestamp);
    let timestamp_status = match (context.captured_at_us, &timestamp) {
        (None, _) => "unknown",
        (Some(_), None) => "out_of_range",
        (Some(_), Some(_)) if context.mode == CaptureMode::Inline => "receive",
        (Some(_), Some(_)) => "capture",
    };
    let message = event.message.as_bytes();
    let truncated = message.len() > MAX_MESSAGE_BYTES;
    let mut row = json!({
        "schema_version": 1,
        "event_type": event.kind,
        "event_id": id,
        "packet_number": context.packet_number,
        "timestamp": timestamp,
        "timestamp_us": context.captured_at_us,
        "timestamp_status": timestamp_status,
        "flow_id": context.flow_id,
        "src_ip": context.source.map(|ep| Ipv4Addr::from(ep.ip).to_string()),
        "src_port": context.source.map(|ep| ep.port),
        "dst_ip": context.destination.map(|ep| Ipv4Addr::from(ep.ip).to_string()),
        "dst_port": context.destination.map(|ep| ep.port),
        "protocol": context.protocol.map(TransportProtocol::as_str),
        "direction": context.direction.map(FlowDirection::as_str),
        "mode": context.mode.as_str(),
        "enforced": context.enforced,
        "action": event.action,
        "sid": event.sid,
        "message": String::from_utf8_lossy(&message[..message.len().min(MAX_MESSAGE_BYTES)]),
        "message_truncated": truncated,
    });
    let Value::Object(fields) = event.fields else {
        return None;
    };
    let row_fields = row.as_object_mut()?;
    for (key, value) in fields {
        if row_fields.insert(key, value).is_some() {
            return None;
        }
    }

    let mut encoded = serde_json::to_string(&row).ok()?;
    if encoded.as_bytes().iter().any(|&byte| byte >= 0x7f) {
        let mut ascii = String::with_capacity(encoded.len() + 1);
        for ch in encoded.chars() {
            if ch < '\u{7f}' {
                ascii.push(ch);
            } else {
                for unit in ch.encode_utf16(&mut [0; 2]) {
                    write!(ascii, "\\u{unit:04x}").ok()?;
                }
            }
        }
        encoded = ascii;
    }
    encoded.push('\n');
    Some(encoded)
}

fn flow_context(flow: &FlowSnapshot, captured_at_us: Option<i64>, mode: CaptureMode) -> Context {
    let destination = if flow.first_source == flow.key.low {
        flow.key.high
    } else {
        flow.key.low
    };
    Context {
        mode,
        captured_at_us,
        flow_id: Some(flow.flow_id),
        source: Some(flow.first_source),
        destination: Some(destination),
        protocol: Some(flow.key.protocol),
        ..Context::default()
    }
}

fn packet_context(result: &PacketResult, mode: CaptureMode) -> Context {
    let mut context = Context {
        mode,
        captured_at_us: Some(result.captured_at_us),
        packet_number: Some(result.packet_number),
        ..Context::default()
    };
    if let Some(packet) = &result.packet {
        context.source = Some(FlowEndpoint {
            ip: packet.src_ip,
            port: packet.src_port,
        });
        context.destination = Some(FlowEndpoint {
            ip: packet.dst_ip,
            port: packet.dst_port,
        });
        context.protocol = Some(packet.protocol);
    }
    if let Some(flow) = &result.flow {
        context.flow_id = Some(flow.flow.flow_id);
        context.direction = Some(flow.direction);
    }
    context
}

fn warning(
    logger: &mut EventLogger<'_>,
    context: Context,
    stream: &StreamSummary,
    reason: &str,
    resolved: bool,
) {
    logger.emit(|| {
        Event::new(
            "reassembly_warning",
            "observe",
            context,
            json!(ReassemblyWarningFields::new(stream, reason, resolved)),
        )
    });
}

fn end_flow(
    logger: &mut EventLogger<'_>,
    ended: &FlowEnd,
    watermark_us: Option<i64>,
    mode: CaptureMode,
) {
    let context = flow_context(&ended.flow, watermark_us, mode);
    for stream in ended.streams.iter().flatten() {
        if !stream.issues.is_empty() {
            let mut oriented = context;
            oriented.direction = Some(stream.direction);
            if stream.direction == FlowDirection::Backward {
                std::mem::swap(&mut oriented.source, &mut oriented.destination);
            }
            warning(logger, oriented, stream, "final_incomplete", false);
        }
    }
    logger.emit(|| {
        let reason = match ended.reason {
            FlowEndReason::Expired => "expired",
            FlowEndReason::Eof => "eof",
            FlowEndReason::Aborted => "aborted",
            FlowEndReason::Stopped => "stopped",
        };
        Event::new(
            "flow",
            "observe",
            context,
            json!(FlowFields::new(&ended.flow, reason, Some(&ended.streams))),
        )
    });
}

fn publish_error(
    logger: &mut EventLogger<'_>,
    context: Context,
    domain: &str,
    reason: &str,
    message: &str,
) {
    logger.emit(|| {
        let mut event = Event::new(
            "engine_error",
            "error",
            context,
            json!({"error_domain": domain, "reason": reason}),
        );
        event.message = message;
        event
    });
}

pub fn publish_capture_error(
    logger: &mut EventLogger<'_>,
    watermark_us: Option<i64>,
    message: &str,
) {
    publish_capture_error_in_mode(logger, watermark_us, message, CaptureMode::Pcap);
}

pub fn publish_capture_error_in_mode(
    logger: &mut EventLogger<'_>,
    watermark_us: Option<i64>,
    message: &str,
    mode: CaptureMode,
) {
    publish_error(
        logger,
        Context {
            mode,
            captured_at_us: watermark_us,
            ..Context::default()
        },
        "capture",
        "read_or_processing_failed",
        message,
    );
}

pub fn publish_queue_close_error(logger: &mut EventLogger<'_>, watermark_us: Option<i64>) {
    publish_error(
        logger,
        Context {
            mode: CaptureMode::Inline,
            captured_at_us: watermark_us,
            ..Context::default()
        },
        "nfqueue",
        "close_failed",
        "NFQUEUE close failed.",
    );
}

pub fn publish_packet(logger: &mut EventLogger<'_>, result: &PacketResult) {
    publish_packet_in_mode(logger, result, CaptureMode::Pcap);
}

pub fn publish_packet_in_mode(
    logger: &mut EventLogger<'_>,
    result: &PacketResult,
    mode: CaptureMode,
) {
    for flow in &result.expired {
        end_flow(logger, flow, Some(result.watermark_us), mode);
    }
    let context = packet_context(result, mode);
    if let Some(error) = result.parse_error {
        logger.emit(|| {
            Event::new(
                "parse_error",
                "skip",
                context,
                json!({
                    "reason": error.as_str(),
                    "captured_bytes": result.captured_bytes,
                    "original_bytes": result.original_bytes,
                }),
            )
        });
        return;
    }
    if let Some(flow) = &result.flow {
        if flow.created {
            logger.emit(|| {
                Event::new(
                    "flow",
                    "observe",
                    flow_context(&flow.flow, Some(result.captured_at_us), mode),
                    json!(FlowFields::new(&flow.flow, "created", None)),
                )
            });
        }
    } else if result.packet.is_some() {
        publish_error(
            logger,
            context,
            "flow",
            "capacity_exceeded",
            "Flow capacity exceeded.",
        );
    }
    if let Some(stream) = &result.reassembly {
        for issue in stream.events.iter() {
            warning(
                logger,
                context,
                stream,
                issue.as_str(),
                issue == ReassemblyIssue::GapFilled,
            );
        }
    }
    if let Some(error) = &result.processing_error {
        publish_error(logger, context, error.domain, error.reason, &error.message);
        return;
    }
    let Some(packet) = &result.packet else {
        return;
    };
    let decision = result.decision.as_ref();
    if let Some(decision) = decision {
        for matched in &decision.matches {
            if matched.action == RuleAction::Pass {
                continue;
            }
            logger.emit(|| {
                let mut event = Event::new(
                    "alert",
                    matched.action.as_str(),
                    context,
                    json!({"scope": matched.scope.as_str(), "match_end": matched.end_offset}),
                );
                event.sid = Some(matched.sid);
                event.message = &matched.message;
                event
            });
        }
    }
    if mode == CaptureMode::Inline {
        return;
    }
    logger.emit(|| {
        let drop = decision.is_some_and(|decision| decision.action == DetectionAction::Drop);
        let sid = decision.and_then(|decision| decision.terminal_sid);
        let stream_scope = match (&result.reassembly, packet.protocol) {
            (Some(_), _) => "bounded_prefix",
            (None, TransportProtocol::Tcp) => "untracked",
            (None, TransportProtocol::Udp) => "not_tcp",
        };
        let mut event = Event::new(
            "verdict",
            if drop { "drop" } else { "allow" },
            context,
            json!({
                "reason": if result.rules_enabled { "rules" } else { "no_rules" },
                "rules_enabled": result.rules_enabled,
                "matched_action": sid.map(|_| if drop { "drop" } else { "pass" }),
                "rule_matches_emitted": decision.map_or(0, |decision| decision.matches.len()),
                "rule_matches_suppressed": decision.map_or(0, |decision| decision.suppressed),
                "stream_window_available": decision.is_some_and(|decision| decision.stream_evaluated),
                "stream_scope": stream_scope,
                "stream_issues": result.reassembly.as_ref().map_or_else(Vec::new, |stream| issue_names(stream.issues)),
            }),
        );
        event.sid = sid;
        event
    });
}

/// Publishes the result of the kernel verdict attempt, independently of the rule decision.
pub fn publish_inline_verdict(
    logger: &mut EventLogger<'_>,
    result: Option<&PacketResult>,
    receipt: &InlineReceipt,
    queue_num: u32,
) {
    logger.emit(|| {
        let context = Context {
            mode: CaptureMode::Inline,
            captured_at_us: Some(receipt.received_at_us),
            enforced: receipt.attempted && receipt.sent,
            ..result.map_or_else(Context::default, |result| {
                packet_context(result, CaptureMode::Inline)
            })
        };
        let decision = result.and_then(|result| result.decision.as_ref());
        let status = match result {
            _ if receipt.fallback => "error",
            Some(result) if result.parse_error.is_some() => "unsupported",
            None => "unknown",
            Some(result)
                if (result.packet.is_some() && result.flow.is_none())
                    || result.reassembly.as_ref().is_some_and(|stream| !stream.issues.is_empty()) =>
            {
                "limited"
            }
            Some(_) => "parsed",
        };
        let reason = if !receipt.sent {
            "verdict_send_failed"
        } else if receipt.reason == VerdictReason::Decision
            && result.is_some_and(|result| !result.rules_enabled)
        {
            "no_rules"
        } else {
            receipt.reason.as_str()
        };
        let mut event = Event::new(
            "verdict",
            receipt.action.as_str(),
            context,
            json!({
                "queue_num": queue_num,
                "queue_packet_id": receipt.id,
                "queue_delivery_number": receipt.delivery_number,
                "verdict_attempted": receipt.attempted,
                "verdict_sent": receipt.sent,
                "fallback": receipt.fallback,
                "reason": reason,
                "inspection_status": status,
                "rules_enabled": result.map(|result| result.rules_enabled),
                "rule_matches_emitted": decision.map_or(0, |decision| decision.matches.len()),
                "rule_matches_suppressed": decision.map_or(0, |decision| decision.suppressed),
                "stream_window_available": decision.is_some_and(|decision| decision.stream_evaluated),
            }),
        );
        if !receipt.fallback {
            event.sid = decision.and_then(|decision| decision.terminal_sid);
        }
        event
    });
}

pub fn publish_finish(logger: &mut EventLogger<'_>, result: &FinishResult) {
    publish_run_finish(logger, result, RunPublication::Pcap);
}

pub fn publish_live_finish(
    logger: &mut EventLogger<'_>,
    result: &FinishResult,
    run: &LivePublication<'_>,
) {
    publish_run_finish(logger, result, RunPublication::Live(run));
}

pub fn publish_inline_finish(
    logger: &mut EventLogger<'_>,
    result: &FinishResult,
    run: &InlinePublication<'_>,
) {
    publish_run_finish(logger, result, RunPublication::Inline(run));
}

enum RunPublication<'a> {
    Pcap,
    Live(&'a LivePublication<'a>),
    Inline(&'a InlinePublication<'a>),
}

fn publish_run_finish(
    logger: &mut EventLogger<'_>,
    result: &FinishResult,
    run: RunPublication<'_>,
) {
    let mode = match run {
        RunPublication::Pcap => CaptureMode::Pcap,
        RunPublication::Live(_) => CaptureMode::Live,
        RunPublication::Inline(_) => CaptureMode::Inline,
    };
    let stats = &result.stats;
    for flow in &result.flows {
        end_flow(logger, flow, stats.watermark_us, mode);
    }
    let logs = logger.stats();
    logger.emit(|| {
        let mut fields = json!({
            "packets_total": stats.packets,
            "packets_parsed": stats.parsed,
            "packets_skipped": stats.skipped,
            "processing_errors": stats.processing_errors,
            "flows_created": stats.flow.created,
            "flows_expired": stats.flow.expired,
            "flows_active_at_finish": stats.flow.active,
            "flows_rejected": stats.flow.rejected,
            "reassembly_bytes_emitted": stats.tcp.bytes_emitted,
            "reassembly_overlap_conflicts": stats.tcp.overlap_conflicts,
            "reassembly_rejected": stats.tcp.rejected,
            "incomplete_directions": stats.incomplete_directions,
            "tcp_memory_bytes": stats.tcp.memory_bytes,
            "tcp_peak_memory_bytes": stats.tcp.peak_memory_bytes,
            "rule_state_bytes": stats.rules.state_bytes,
            "rule_peak_state_bytes": stats.rules.peak_state_bytes,
            "rules_enabled": stats.rules_enabled,
            "rule_packets_evaluated": stats.rules.packets_evaluated,
            "rule_matches_emitted": stats.rules.events_emitted,
            "rule_matches_suppressed": stats.rules.suppressed,
            "rule_matches_total": stats.rules.events_emitted + stats.rules.suppressed,
            "detections": stats.detections,
            "simulated_drop_packets": stats.rules.drops,
            "actual_drop_packets": 0,
            "capture_complete": stats.capture_complete,
            "log_status_at_emit": "ok",
            "log_events_attempted": logs.attempted + 1,
            "log_events_written": logs.written + 1,
            "log_events_failed": logs.failed_events,
            "log_events_dropped": logs.dropped,
            "log_io_errors": logs.io_errors,
            "alert_events_written": logs.alert_written,
        });
        match run {
            RunPublication::Pcap => {}
            RunPublication::Live(run) => {
                fields["interface"] = json!(run.interface);
                fields["run_complete"] = json!(run.run_complete);
                fields["stop_reason"] = json!(run.stop_reason);
                fields["capture_stats"] = capture_fields(run.capture);
            }
            RunPublication::Inline(run) => {
                let queue = run.queue.copied().unwrap_or_default();
                fields["queue_num"] = json!(run.queue_num);
                fields["run_complete"] = json!(run.run_complete);
                fields["stop_reason"] = json!(run.stop_reason);
                fields["simulated_drop_packets"] = json!(0);
                fields["logical_rule_drop_packets"] = json!(stats.rules.drops);
                fields["actual_drop_packets"] = json!(queue.dropped);
                fields["actual_accept_packets"] = json!(queue.accepted);
                fields["fallback_drop_packets"] = json!(queue.fallback_drops);
                fields["queue_stats"] = json!({
                    "callbacks": queue.callbacks,
                    "valid_ids": queue.valid_ids,
                    "attempts": queue.attempts,
                    "accepted": queue.accepted,
                    "dropped": queue.dropped,
                    "failed": queue.failed,
                    "missing_ids": queue.missing_ids,
                    "processing_errors": queue.processing_errors,
                    "receive_errors": queue.receive_errors,
                    "overflow_errors": queue.overflow_errors,
                    "close_errors": queue.close_errors,
                });
            }
        }
        Event::new(
            "stats",
            "none",
            Context {
                mode,
                captured_at_us: stats.watermark_us,
                ..Context::default()
            },
            fields,
        )
    });
}

fn capture_fields(capture: Option<&CaptureStats>) -> Value {
    let status = match capture {
        Some(capture) if capture.available => "available",
        Some(_) => "unavailable",
        None => "not_open",
    };
    let counters = capture.filter(|capture| capture.available);
    let error = capture.map_or(&[][..], |capture| capture.error.as_bytes());
    json!({
        "status": status,
        "ps_recv": counters.map(|capture| capture.received),
        "ps_drop": counters.map(|capture| capture.dropped),
        "ps_ifdrop": counters.map(|capture| capture.interface_dropped),
        "ifdrop_availability": "platform_dependent",
        "counter_bits": capture.map(|capture| capture.counter_bits),
        "sample": "before_close",
        "error": String::from_utf8_lossy(&error[..error.len().min(MAX_MESSAGE_BYTES)]),
    })
}
