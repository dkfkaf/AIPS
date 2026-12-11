//! Human-readable inspection results and run summaries.

use std::fmt::Write as _;
use std::io::{self, Write};
use std::net::Ipv4Addr;

use miniips::engine::{EngineStats, FlowEnd, PacketMetadata, PacketResult, StreamSummary};
use miniips::events::{CaptureMode, LoggerStats};
use miniips::flow::FlowObservation;
use miniips::live::CaptureStats;
use miniips::nfqueue::{InlineReceipt, QueueStats};
use miniips::packet::TransportProtocol;
use miniips::reassembly::ReassemblyEnd;
use miniips::rules::DetectionDecision;

pub(super) fn write_inline_verdict(
    output: &mut dyn Write,
    receipt: &InlineReceipt,
) -> io::Result<()> {
    writeln!(
        output,
        "nfqueue_verdict id={} action={} sent={} enforced={}",
        receipt.id,
        receipt.action.as_str(),
        u8::from(receipt.sent),
        u8::from(receipt.sent),
    )
}

pub(super) fn write_logger_summary(
    output: &mut dyn Write,
    stats: &LoggerStats,
    log_complete: bool,
) -> io::Result<()> {
    writeln!(
        output,
        concat!(
            "logger_summary attempted={} written={} failed={} dropped={} io_errors={}",
            " alert_events_written={} log_complete={}"
        ),
        stats.attempted,
        stats.written,
        stats.failed_events,
        stats.dropped,
        stats.io_errors,
        stats.alert_written,
        u8::from(log_complete),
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
    writeln!(
        output,
        concat!(
            "nfqueue_summary callbacks={} valid_ids={} attempts={} accepted={} dropped={}",
            " failed={} fallback_drops={} missing_ids={} close_errors={}"
        ),
        stats.callbacks,
        stats.valid_ids,
        stats.attempts,
        stats.accepted,
        stats.dropped,
        stats.failed,
        stats.fallback_drops,
        stats.missing_ids,
        stats.close_errors,
    )
}

pub(super) fn write_capture_summary(
    output: &mut dyn Write,
    stats: &CaptureStats,
    stop_reason: &str,
) -> io::Result<()> {
    let status = if stats.available {
        "available"
    } else {
        "unavailable"
    };
    writeln!(
        output,
        concat!(
            "capture_summary status={} ps_recv={} ps_drop={} ps_ifdrop={}",
            " ifdrop_availability=platform_dependent stop_reason={}"
        ),
        status, stats.received, stats.dropped, stats.interface_dropped, stop_reason,
    )
}

pub(super) fn write_plain_result(
    output: &mut dyn Write,
    result: &PacketResult,
    mode: CaptureMode,
) -> io::Result<()> {
    write_ended_streams(output, &result.expired)?;
    if let Some(packet) = result
        .packet
        .as_ref()
        .filter(|_| result.processing_error.is_none())
    {
        write_packet(
            output,
            result.packet_number,
            packet,
            result.flow.as_ref(),
            result.reassembly.as_ref(),
        )?;
        if let Some(stream) = &result.reassembly {
            write_reassembly_events(output, stream)?;
        }
        if let Some(decision) = &result.decision {
            write_decision(
                output,
                result.packet_number,
                result.flow.as_ref(),
                decision,
                mode,
            )?;
        }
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
    writeln!(
        output,
        concat!(
            "reassembly_summary bytes_emitted={} overlap_conflicts={} rejected={} active={}",
            " memory_bytes={} peak_memory_bytes={}"
        ),
        tcp.bytes_emitted,
        tcp.overlap_conflicts,
        tcp.rejected,
        tcp.active_flows,
        tcp.memory_bytes,
        tcp.peak_memory_bytes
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
    packet: u64,
    flow: Option<&FlowObservation>,
    decision: &DetectionDecision,
    mode: CaptureMode,
) -> io::Result<()> {
    let flow_id = flow.map_or_else(
        || "untracked".to_owned(),
        |flow| flow.flow.flow_id.to_string(),
    );
    for item in &decision.matches {
        writeln!(
            output,
            concat!(
                "rule_match packet={} flow_id={} sid={} action={} scope={} match_end={}",
                " message={} mode={} enforced=false"
            ),
            packet,
            flow_id,
            item.sid,
            item.action.as_str(),
            item.scope.as_str(),
            item.end_offset,
            encoded_message(&item.message),
            mode.as_str(),
        )?;
    }
    let terminal = decision
        .terminal_sid
        .map_or_else(|| "none".to_owned(), |sid| sid.to_string());
    writeln!(
        output,
        concat!(
            "decision packet={} action={} terminal_sid={} emitted={} suppressed={}",
            " stream_evaluated={} mode={} enforced=false"
        ),
        packet,
        decision.action.as_str(),
        terminal,
        decision.matches.len(),
        decision.suppressed,
        u8::from(decision.stream_evaluated),
        mode.as_str(),
    )
}

fn encoded_message(message: &str) -> String {
    let quoted = serde_json::Value::String(message.to_owned()).to_string();
    let mut ascii = String::with_capacity(quoted.len());
    for unit in quoted.encode_utf16() {
        if unit < 0x7f {
            ascii.push(char::from(unit as u8));
        } else {
            write!(ascii, "\\u{unit:04x}").expect("formatting a String cannot fail");
        }
    }
    ascii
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
    if let Some(end) = stream.end {
        let reason = match end {
            ReassemblyEnd::IdleTimeout => "idle_timeout",
            ReassemblyEnd::CaptureEnd => "capture_end",
        };
        write!(
            output,
            "reassembly_end flow_id={} direction={} reason={reason}",
            stream.flow_id,
            stream.direction.as_str()
        )?;
        write_stream_fields(output, stream)?;
        return writeln!(output);
    }
    for event in stream.events.iter() {
        write!(
            output,
            "reassembly_event flow_id={} direction={} reason={}",
            stream.flow_id,
            stream.direction.as_str(),
            event.as_str()
        )?;
        write_stream_fields(output, stream)?;
        writeln!(output)?;
    }
    Ok(())
}

fn write_packet(
    output: &mut dyn Write,
    sequence: u64,
    packet: &PacketMetadata,
    flow: Option<&FlowObservation>,
    stream: Option<&StreamSummary>,
) -> io::Result<()> {
    write!(
        output,
        concat!(
            "packet={} timestamp_us={} protocol={} src_ip={} src_port={} dst_ip={} dst_port={}",
            " ip_bytes={} ip_header_bytes={} transport_header_bytes={} payload_bytes={}"
        ),
        sequence,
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
    if let Some(flow) = flow {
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
    if let Some(stream) = stream {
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
