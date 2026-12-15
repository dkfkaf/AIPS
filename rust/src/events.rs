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
use crate::rules::DetectionAction;

mod fields;
mod writer;

use fields::{FlowFields, ReassemblyWarningFields};
pub use writer::{EventLogger, LogOpenError, LoggerStats, ignore_file_size_signal};

const MAX_MESSAGE_BYTES: usize = 4_096;
const FIRST_MICROS_OF_YEAR_10000: i64 = 253_402_300_800_000_000;

string_enum! {
    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    pub enum CaptureMode {
        #[default]
        Pcap => "pcap",
        Live => "live",
        Inline => "inline",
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

impl Context {
    fn new(mode: CaptureMode, captured_at_us: Option<i64>) -> Self {
        Self {
            mode,
            captured_at_us,
            ..Self::default()
        }
    }
}

impl EventLogger<'_> {
    pub(crate) fn ai_event(
        &mut self,
        mode: CaptureMode,
        now: Option<i64>,
        flow_id: Option<u64>,
        kind: &'static str,
        action: &'static str,
        fields: Value,
    ) {
        self.emit(|| {
            let mut context = Context::new(mode, now);
            context.flow_id = flow_id;
            Event::new(kind, action, context, fields)
        });
    }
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

    fn with_verdict_fields(mut self, result: Option<&PacketResult>) -> Self {
        let decision = result.and_then(|result| result.decision.as_ref());
        self.fields["rules_enabled"] = json!(result.map(|result| result.rules_enabled));
        self.fields["rule_matches_emitted"] =
            json!(decision.map_or(0, |decision| decision.matches.len()));
        self.fields["rule_matches_suppressed"] =
            json!(decision.map_or(0, |decision| decision.suppressed));
        self.fields["stream_window_available"] =
            json!(decision.is_some_and(|decision| decision.stream_evaluated));
        self.sid = decision.and_then(|decision| decision.terminal_sid);
        self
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

    let mut encoded = to_ascii_json(&row).ok()?;
    encoded.push('\n');
    Some(encoded)
}

/// JSONL records and console rule messages use the same ASCII escapes, including DEL.
pub fn to_ascii_json(value: &impl serde::Serialize) -> serde_json::Result<String> {
    let encoded = serde_json::to_string(value)?;
    if encoded.bytes().all(|byte| byte < 0x7f) {
        return Ok(encoded);
    }
    let mut ascii = String::with_capacity(encoded.len() + 1);
    for unit in encoded.encode_utf16() {
        if unit < 0x7f {
            ascii.push(char::from(unit as u8));
        } else {
            write!(ascii, "\\u{unit:04x}").expect("formatting a String cannot fail");
        }
    }
    Ok(ascii)
}

fn flow_context(flow: &FlowSnapshot, captured_at_us: Option<i64>, mode: CaptureMode) -> Context {
    let destination = if flow.first_source == flow.key.low {
        flow.key.high
    } else {
        flow.key.low
    };
    Context {
        flow_id: Some(flow.flow_id),
        source: Some(flow.first_source),
        destination: Some(destination),
        protocol: Some(flow.key.protocol),
        ..Context::new(mode, captured_at_us)
    }
}

fn packet_context(result: &PacketResult, mode: CaptureMode) -> Context {
    let mut context = Context {
        packet_number: Some(result.packet_number),
        ..Context::new(mode, Some(result.captured_at_us))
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
    reason: &'static str,
    resolved: bool,
) {
    if !logger.sample(reason) {
        return;
    }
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
    if logger.omit_for_review() {
        return;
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
        Context::new(mode, watermark_us),
        "capture",
        "read_or_processing_failed",
        message,
    );
}

pub fn publish_queue_close_error(logger: &mut EventLogger<'_>, watermark_us: Option<i64>) {
    publish_error(
        logger,
        Context::new(CaptureMode::Inline, watermark_us),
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
        if !logger.sample(error.as_str()) {
            return;
        }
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
        if flow.created && !logger.omit_for_review() {
            logger.emit(|| {
                Event::new(
                    "flow",
                    "observe",
                    flow_context(&flow.flow, Some(result.captured_at_us), mode),
                    json!(FlowFields::new(&flow.flow, "created", None)),
                )
            });
        }
    } else if result.packet.is_some() && logger.sample("capacity_exceeded") {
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
    let mut alerted = false;
    if let Some(decision) = decision {
        for matched in decision.detections() {
            alerted = true;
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
    let drop = decision.is_some_and(|decision| decision.action == DetectionAction::Drop);
    if mode == CaptureMode::Inline || (!alerted && !drop && logger.omit_for_review()) {
        return;
    }
    logger.emit(|| {
        let sid = decision.and_then(|decision| decision.terminal_sid);
        let stream_scope = match (&result.reassembly, packet.protocol) {
            (Some(_), _) => "bounded_prefix",
            (None, TransportProtocol::Tcp) => "untracked",
            (None, TransportProtocol::Udp) => "not_tcp",
        };
        Event::new(
            "verdict",
            if drop { "drop" } else { "allow" },
            context,
            json!({
                "reason": if result.rules_enabled { "rules" } else { "no_rules" },
                "matched_action": sid.map(|_| if drop { "drop" } else { "pass" }),
                "stream_scope": stream_scope,
                "stream_issues": result.reassembly.as_ref().map(|stream| stream.issues).unwrap_or_default(),
            }),
        )
        .with_verdict_fields(Some(result))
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
        let mut context = match result {
            Some(result) => packet_context(result, CaptureMode::Inline),
            None => Context::new(CaptureMode::Inline, None),
        };
        context.captured_at_us = Some(receipt.received_at_us);
        context.enforced = receipt.attempted && receipt.sent;
        let stream = result.and_then(|result| result.reassembly.as_ref());
        let status = match result {
            _ if receipt.fallback => "error",
            Some(result) if result.parse_error.is_some() => "unsupported",
            Some(result) if result.packet.is_some() && result.flow.is_none() => "limited",
            Some(_) if stream.is_some_and(|stream| !stream.issues.is_empty()) => "limited",
            Some(_) => "parsed",
            None => "unknown",
        };
        let reason = match receipt.reason {
            _ if !receipt.sent => "verdict_send_failed",
            VerdictReason::Decision if result.is_some_and(|result| !result.rules_enabled) => {
                "no_rules"
            }
            reason => reason.as_str(),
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
            }),
        )
        .with_verdict_fields(result);
        if receipt.fallback {
            event.sid = None;
        }
        event
    });
}

pub fn publish_finish(logger: &mut EventLogger<'_>, result: &FinishResult) {
    publish_run_finish(logger, result, CaptureMode::Pcap, |_| {});
}

pub fn publish_live_finish(
    logger: &mut EventLogger<'_>,
    result: &FinishResult,
    run: &LivePublication<'_>,
) {
    publish_run_finish(logger, result, CaptureMode::Live, |fields| {
        fields["interface"] = json!(run.interface);
        fields["run_complete"] = json!(run.run_complete);
        fields["stop_reason"] = json!(run.stop_reason);
        fields["capture_stats"] = capture_fields(run.capture);
    });
}

pub fn publish_inline_finish(
    logger: &mut EventLogger<'_>,
    result: &FinishResult,
    run: &InlinePublication<'_>,
) {
    publish_run_finish(logger, result, CaptureMode::Inline, |fields| {
        let queue = run.queue.copied().unwrap_or_default();
        fields["queue_num"] = json!(run.queue_num);
        fields["run_complete"] = json!(run.run_complete);
        fields["stop_reason"] = json!(run.stop_reason);
        fields["simulated_drop_packets"] = json!(0);
        fields["logical_rule_drop_packets"] = json!(result.stats.rules.drops);
        fields["actual_drop_packets"] = json!(queue.dropped);
        fields["actual_accept_packets"] = json!(queue.accepted);
        fields["fallback_drop_packets"] = json!(queue.fallback_drops);
        fields["queue_stats"] = json!(queue);
    });
}

fn publish_run_finish(
    logger: &mut EventLogger<'_>,
    result: &FinishResult,
    mode: CaptureMode,
    add_mode_fields: impl FnOnce(&mut Value),
) {
    let stats = &result.stats;
    for flow in &result.flows {
        end_flow(logger, flow, stats.watermark_us, mode);
    }
    let logs = logger.stats();
    let review = logger.is_review();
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
            "capture_complete": stats.capture_complete,
            "log_status_at_emit": "ok",
            "log_events_attempted": logs.attempted + 1,
            "log_events_written": logs.written + 1,
            "log_events_failed": logs.failed_events,
            "log_events_dropped": logs.dropped,
            "log_io_errors": logs.io_errors,
            "alert_events_written": logs.alert_written,
        });
        if mode != CaptureMode::Inline {
            fields["simulated_drop_packets"] = json!(stats.rules.drops);
            fields["actual_drop_packets"] = json!(0);
        }
        if review {
            fields["flows_peak_active"] = json!(stats.flows_peak_active);
        }
        add_mode_fields(&mut fields);
        Event::new(
            "stats",
            "none",
            Context::new(mode, stats.watermark_us),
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
