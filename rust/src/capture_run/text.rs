//! Human-readable inspection results and run summaries.

use std::io::{self, Write};
use std::net::Ipv4Addr;

use miniips::engine::{EngineStats, FlowEnd, PacketMetadata, PacketResult, StreamSummary};
use miniips::events::{CaptureMode, LoggerStats, to_ascii_json};
use miniips::live::CaptureStats;
use miniips::nfqueue::{InlineReceipt, QueueStats};
use miniips::packet::TransportProtocol;
use miniips::reassembly::ReassemblyEnd;
use miniips::rules::DetectionDecision;

// Keep each label beside its value and emit the entire record with one writeln!.
macro_rules! record {
    ($output:expr, $name:literal, $($key:ident = $value:expr),+ $(,)?) => {
        writeln!($output, concat!($name, $(" ", stringify!($key), "={}"),+), $($value),+)
    };
}

pub(super) fn write_inline_verdict(
    output: &mut dyn Write,
    receipt: &InlineReceipt,
) -> io::Result<()> {
    let sent = u8::from(receipt.sent);
    record!(
        output,
        "nfqueue_verdict",
        id = receipt.id,
        action = receipt.action.as_str(),
        sent = sent,
        enforced = sent,
    )
}

pub(super) fn write_logger_summary(
    output: &mut dyn Write,
    stats: &LoggerStats,
    log_complete: bool,
) -> io::Result<()> {
    record!(
        output,
        "logger_summary",
        attempted = stats.attempted,
        written = stats.written,
        failed = stats.failed_events,
        dropped = stats.dropped,
        io_errors = stats.io_errors,
        alert_events_written = stats.alert_written,
        log_complete = u8::from(log_complete),
    )
}

pub(super) fn write_ended_streams(output: &mut dyn Write, flows: &[FlowEnd]) -> io::Result<()> {
    for ended in flows {
        for stream in ended.streams.iter().flatten() {
            write_reassembly_events(output, stream)?;
        }
    }
    Ok(())
}

pub(super) fn write_queue_summary(output: &mut dyn Write, stats: &QueueStats) -> io::Result<()> {
    record!(
        output,
        "nfqueue_summary",
        callbacks = stats.callbacks,
        valid_ids = stats.valid_ids,
        attempts = stats.attempts,
        accepted = stats.accepted,
        dropped = stats.dropped,
        failed = stats.failed,
        fallback_drops = stats.fallback_drops,
        missing_ids = stats.missing_ids,
        close_errors = stats.close_errors,
    )
}

pub(super) fn write_capture_summary(
    output: &mut dyn Write,
    stats: &CaptureStats,
    stop_reason: &str,
) -> io::Result<()> {
    record!(
        output,
        "capture_summary",
        status = if stats.available {
            "available"
        } else {
            "unavailable"
        },
        ps_recv = stats.received,
        ps_drop = stats.dropped,
        ps_ifdrop = stats.interface_dropped,
        ifdrop_availability = "platform_dependent",
        stop_reason = stop_reason,
    )
}

pub(super) fn write_plain_result(
    output: &mut dyn Write,
    result: &PacketResult,
    mode: CaptureMode,
) -> io::Result<()> {
    write_ended_streams(output, &result.expired)?;
    let (Some(packet), None) = (&result.packet, &result.processing_error) else {
        return Ok(());
    };
    write_packet(output, result, packet)?;
    if let Some(stream) = &result.reassembly {
        write_reassembly_events(output, stream)?;
    }
    if let Some(decision) = &result.decision {
        write_decision(output, result, decision, mode)?;
    }
    Ok(())
}

pub(super) fn write_summary(
    output: &mut dyn Write,
    stats: &EngineStats,
    mode: CaptureMode,
) -> io::Result<()> {
    writeln!(
        output,
        "{}_summary packets={} parsed={} skipped={}",
        mode.as_str(),
        stats.packets,
        stats.parsed,
        stats.skipped,
    )?;
    let flow = &stats.flow;
    writeln!(
        output,
        "flow_summary created={} active={} expired={} rejected={}",
        flow.created, flow.active, flow.expired, flow.rejected
    )?;
    let tcp = &stats.tcp;
    record!(
        output,
        "reassembly_summary",
        bytes_emitted = tcp.bytes_emitted,
        overlap_conflicts = tcp.overlap_conflicts,
        rejected = tcp.rejected,
        active = tcp.active_flows,
        memory_bytes = tcp.memory_bytes,
        peak_memory_bytes = tcp.peak_memory_bytes,
    )?;
    if stats.rules_enabled {
        let rules = &stats.rules;
        writeln!(
            output,
            concat!(
                "detection_summary packets={} events={} suppressed={} {}={} active={}",
                " state_bytes={} peak_state_bytes={} mode={} enforced=false"
            ),
            rules.packets_evaluated,
            rules.events_emitted,
            rules.suppressed,
            if matches!(mode, CaptureMode::Inline) {
                "logical_drops"
            } else {
                "simulated_drops"
            },
            rules.drops,
            rules.active_flows,
            rules.state_bytes,
            rules.peak_state_bytes,
            mode.as_str(),
        )?;
    }
    Ok(())
}

fn write_decision(
    output: &mut dyn Write,
    result: &PacketResult,
    decision: &DetectionDecision,
    mode: CaptureMode,
) -> io::Result<()> {
    let flow_id = result.flow.as_ref().map_or_else(
        || "untracked".to_owned(),
        |flow| flow.flow.flow_id.to_string(),
    );
    for item in &decision.matches {
        record!(
            output,
            "rule_match",
            packet = result.packet_number,
            flow_id = flow_id,
            sid = item.sid,
            action = item.action.as_str(),
            scope = item.scope.as_str(),
            match_end = item.end_offset,
            message = to_ascii_json(&item.message)?,
            mode = mode.as_str(),
            enforced = false,
        )?;
    }
    let terminal = decision
        .terminal_sid
        .map_or_else(|| "none".to_owned(), |sid| sid.to_string());
    record!(
        output,
        "decision",
        packet = result.packet_number,
        action = decision.action.as_str(),
        terminal_sid = terminal,
        emitted = decision.matches.len(),
        suppressed = decision.suppressed,
        stream_evaluated = u8::from(decision.stream_evaluated),
        mode = mode.as_str(),
        enforced = false,
    )
}

fn write_stream_fields(output: &mut dyn Write, stream: &StreamSummary) -> io::Result<()> {
    write!(
        output,
        " stream_bytes={} stream_new_bytes={} stream_pending_bytes={} stream_closed={} issues=",
        stream.bytes,
        stream.new_bytes,
        stream.pending_bytes,
        u8::from(stream.closed)
    )?;
    let mut issues = stream.issues.iter();
    if let Some(first) = issues.next() {
        write!(output, "{}", first.as_str())?;
        for issue in issues {
            write!(output, ",{}", issue.as_str())?;
        }
    } else {
        write!(output, "none")?;
    }
    Ok(())
}

fn write_reassembly_events(output: &mut dyn Write, stream: &StreamSummary) -> io::Result<()> {
    let mut write_event = |kind: &str, reason: &str| {
        write!(
            output,
            "reassembly_{kind} flow_id={} direction={} reason={reason}",
            stream.flow_id,
            stream.direction.as_str()
        )?;
        write_stream_fields(output, stream)?;
        writeln!(output)
    };
    if let Some(end) = stream.end {
        let reason = match end {
            ReassemblyEnd::IdleTimeout => "idle_timeout",
            ReassemblyEnd::CaptureEnd => "capture_end",
        };
        return write_event("end", reason);
    }
    for event in stream.events.iter() {
        write_event("event", event.as_str())?;
    }
    Ok(())
}

fn write_packet(
    output: &mut dyn Write,
    result: &PacketResult,
    packet: &PacketMetadata,
) -> io::Result<()> {
    write!(
        output,
        concat!(
            "packet={} timestamp_us={} protocol={} src_ip={} src_port={} dst_ip={} dst_port={}",
            " ip_bytes={} ip_header_bytes={} transport_header_bytes={} payload_bytes={}"
        ),
        result.packet_number,
        packet.captured_at_us,
        packet.protocol.as_str(),
        Ipv4Addr::from(packet.src_ip),
        packet.src_port,
        Ipv4Addr::from(packet.dst_ip),
        packet.dst_port,
        packet.ip_total_length,
        packet.ip_header_bytes,
        packet.transport_header_bytes,
        packet.payload_bytes
    )?;
    if let Some(tcp) = &packet.tcp {
        write!(
            output,
            " tcp_seq={} tcp_ack={} tcp_flags={}",
            tcp.sequence_number, tcp.acknowledgement_number, tcp.flags
        )?;
    }
    if let Some(flow) = &result.flow {
        write!(
            output,
            concat!(
                " flow_id={} direction={} fwd_packets={} bwd_packets={}",
                " fwd_bytes={} bwd_bytes={}"
            ),
            flow.flow.flow_id,
            flow.direction.as_str(),
            flow.flow.fwd.packets,
            flow.flow.bwd.packets,
            flow.flow.fwd.bytes,
            flow.flow.bwd.bytes
        )?;
    } else {
        write!(output, " flow_id=untracked direction=unknown")?;
    }
    if let Some(stream) = &result.reassembly {
        write_stream_fields(output, stream)?;
    } else {
        let status = if packet.protocol == TransportProtocol::Tcp {
            "untracked"
        } else {
            "not_tcp"
        };
        write!(output, " stream_status={status}")?;
    }
    writeln!(output)
}
