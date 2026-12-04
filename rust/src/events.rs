//! Synchronous JSONL publication for offline and passive live inspection.

use std::fmt::{self, Write as _};
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::mem::MaybeUninit;
use std::net::Ipv4Addr;
use std::os::fd::IntoRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use serde_json::{Value, json};

use crate::engine::{FinishResult, FlowEnd, FlowEndReason, PacketResult, StreamSummary};
use crate::flow::{FlowDirection, FlowDirectionStats, FlowEndpoint, FlowSnapshot, TcpFlowState};
use crate::live::CaptureStats;
use crate::packet::TransportProtocol;
use crate::reassembly::{ReassemblyIssue, ReassemblyIssues};
use crate::rules::{DetectionAction, RuleAction};

const MAX_LINE_BYTES: usize = 65_536;
const MAX_MESSAGE_BYTES: usize = 4_096;
const MICROS_PER_SECOND: i64 = 1_000_000;
const FIRST_MICROS_OF_YEAR_10000: i64 = 253_402_300_800_000_000;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum CaptureMode {
    #[default]
    Pcap,
    Live,
}

impl CaptureMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pcap => "pcap",
            Self::Live => "live",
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

#[derive(Debug)]
pub struct LogOpenError;

impl fmt::Display for LogOpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Cannot create new JSONL file; it may exist or its parent is unavailable.")
    }
}

impl std::error::Error for LogOpenError {}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LoggerStats {
    pub attempted: u64,
    pub written: u64,
    pub failed_events: u64,
    pub dropped: u64,
    pub io_errors: u64,
    pub alert_written: u64,
    pub failed: bool,
    pub finished: bool,
}

enum Output<'a> {
    Borrowed(&'a mut dyn Write),
    Owned(File),
    Closed,
}

/// After the first failure, counts later events without trying to append them.
pub struct EventLogger<'a> {
    output: Output<'a>,
    stats: LoggerStats,
}

impl<'a> EventLogger<'a> {
    pub fn stdout(output: &'a mut dyn Write) -> Self {
        Self {
            output: Output::Borrowed(output),
            stats: LoggerStats::default(),
        }
    }

    pub fn file(path: &Path) -> Result<Self, LogOpenError> {
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|_| LogOpenError)?;
        Ok(Self {
            output: Output::Owned(file),
            stats: LoggerStats::default(),
        })
    }

    fn emit<'event>(&mut self, make: impl FnOnce() -> Event<'event>) {
        let Some(id) = self.stats.attempted.checked_add(1) else {
            self.stats.failed = true;
            return;
        };
        self.stats.attempted = id;
        if self.stats.failed {
            self.stats.dropped += 1;
            return;
        }
        if self.stats.finished {
            self.fail_event(false);
            return;
        }

        let event = make();
        let alert = event.kind == "alert";
        let Some(line) = line_for(event, id).filter(|line| line.len() <= MAX_LINE_BYTES) else {
            self.fail_event(false);
            return;
        };
        let result = match &mut self.output {
            Output::Borrowed(output) => output.write_all(line.as_bytes()),
            Output::Owned(file) => write_file(file, line.as_bytes()),
            Output::Closed => Err(io::ErrorKind::BrokenPipe.into()),
        };
        if result.is_err() {
            self.fail_event(true);
            return;
        }
        self.stats.written += 1;
        self.stats.alert_written += u64::from(alert);
    }

    fn fail_event(&mut self, io_error: bool) {
        self.stats.failed_events += 1;
        self.stats.io_errors += u64::from(io_error);
        self.stats.failed = true;
    }

    pub fn finish(&mut self) -> bool {
        if self.stats.finished {
            return !self.stats.failed;
        }
        self.stats.finished = true;
        let output_error = match std::mem::replace(&mut self.output, Output::Closed) {
            Output::Borrowed(output) if !self.stats.failed => output.flush().is_err(),
            Output::Owned(file) => {
                // SAFETY: ownership was released by into_raw_fd, so close exactly once.
                // Linux releases the descriptor even when close reports EINTR.
                unsafe { libc::close(file.into_raw_fd()) != 0 }
            }
            _ => false,
        };
        if output_error {
            self.stats.io_errors += 1;
            self.stats.failed = true;
        }
        !self.stats.failed
    }

    pub fn failed(&self) -> bool {
        self.stats.failed
    }

    pub fn stats(&self) -> LoggerStats {
        self.stats
    }
}

impl Drop for EventLogger<'_> {
    fn drop(&mut self) {
        self.finish();
    }
}

/// Call at CLI startup when logging is enabled to receive an I/O error on file-size limits.
pub fn ignore_file_size_signal() -> io::Result<()> {
    // SAFETY: SIGXFSZ is a valid Linux signal and SIG_IGN installs no Rust callback.
    if unsafe { libc::signal(libc::SIGXFSZ, libc::SIG_IGN) } == libc::SIG_ERR {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn write_file(file: &mut File, mut remaining: &[u8]) -> io::Result<()> {
    let mut interruptions = 0;
    while !remaining.is_empty() {
        match file.write(remaining) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(count) => {
                remaining = &remaining[count..];
                interruptions = 0;
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted && interruptions < 16 => {
                interruptions += 1;
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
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
    let seconds: libc::time_t = captured_at_us / MICROS_PER_SECOND;
    let remainder = captured_at_us % MICROS_PER_SECOND;
    let mut utc = MaybeUninit::uninit();
    // SAFETY: seconds lives for the call and utc is writable storage for libc::tm.
    // gmtime_r initializes it on success without using shared time storage.
    if unsafe { libc::gmtime_r(&seconds, utc.as_mut_ptr()) }.is_null() {
        return None;
    }
    // SAFETY: a non-null return above indicates that libc initialized utc.
    let utc = unsafe { utc.assume_init() };
    Some(format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{remainder:06}Z",
        utc.tm_year + 1900,
        utc.tm_mon + 1,
        utc.tm_mday,
        utc.tm_hour,
        utc.tm_min,
        utc.tm_sec
    ))
}

fn line_for(event: Event<'_>, id: u64) -> Option<String> {
    let context = event.context;
    if context.packet_number == Some(0) || context.flow_id == Some(0) || event.sid == Some(0) {
        return None;
    }
    let timestamp = context.captured_at_us.and_then(timestamp);
    let timestamp_status = match (context.captured_at_us, &timestamp) {
        (None, _) => "unknown",
        (Some(_), None) => "out_of_range",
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
        "enforced": false,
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

fn issue_names(issues: ReassemblyIssues) -> Vec<&'static str> {
    issues.iter().map(ReassemblyIssue::as_str).collect()
}

fn stream_fields(stream: &StreamSummary) -> Value {
    json!({
        "direction": stream.direction.as_str(),
        "bytes": stream.bytes,
        "new_bytes": stream.new_bytes,
        "pending_bytes": stream.pending_bytes,
        "fin_seen": stream.fin_seen,
        "closed": stream.closed,
        "issues": issue_names(stream.issues),
    })
}

fn direction_fields(stats: &FlowDirectionStats) -> Value {
    json!({
        "packets": stats.packets,
        "bytes": stats.bytes,
        "iat_sum_us": stats.iat_sum_us,
        "iat_samples": stats.iat_samples,
        "syn": stats.syn_count,
        "ack": stats.ack_count,
        "fin": stats.fin_count,
        "rst": stats.rst_count,
        "psh": stats.psh_count,
    })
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

fn flow_fields(flow: &FlowSnapshot, reason: &str) -> Value {
    json!({
        "reason": reason,
        "first_seen_us": flow.first_seen_us,
        "last_seen_us": flow.last_seen_us,
        "fwd": direction_fields(&flow.fwd),
        "bwd": direction_fields(&flow.bwd),
        "tcp_state": flow.tcp_state.map(tcp_state_name),
    })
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
        let mut fields = stream_fields(stream);
        fields.as_object_mut().unwrap().remove("direction");
        fields["reason"] = json!(reason);
        fields["severity"] = json!(if resolved { "info" } else { "warning" });
        fields["resolved"] = json!(resolved);
        Event::new("reassembly_warning", "observe", context, fields)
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
        let mut fields = flow_fields(&ended.flow, reason);
        fields["reassembly"] = ended.streams.iter().flatten().map(stream_fields).collect();
        Event::new("flow", "observe", context, fields)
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
                    flow_fields(&flow.flow, "created"),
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

pub fn publish_finish(logger: &mut EventLogger<'_>, result: &FinishResult) {
    publish_run_finish(logger, result, None);
}

pub fn publish_live_finish(
    logger: &mut EventLogger<'_>,
    result: &FinishResult,
    run: &LivePublication<'_>,
) {
    publish_run_finish(logger, result, Some(run));
}

fn publish_run_finish(
    logger: &mut EventLogger<'_>,
    result: &FinishResult,
    live: Option<&LivePublication<'_>>,
) {
    let mode = if live.is_some() {
        CaptureMode::Live
    } else {
        CaptureMode::Pcap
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
        if let Some(run) = live {
            fields["interface"] = json!(run.interface);
            fields["run_complete"] = json!(run.run_complete);
            fields["stop_reason"] = json!(run.stop_reason);
            fields["capture_stats"] = capture_fields(run.capture);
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
