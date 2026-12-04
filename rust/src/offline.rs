use std::error::Error;
use std::fmt::Write as _;
use std::io::{self, Write};
use std::net::Ipv4Addr;
use std::path::Path;

use miniips::capture::OfflineCapture;
use miniips::cli::{Config, LogDestination};
use miniips::engine::{
    Engine, EngineConfig, EngineEnd, EngineStats, PacketMetadata, PacketResult, StreamSummary,
};
use miniips::events::{EventLogger, publish_capture_error, publish_finish, publish_packet};
use miniips::flow::{FlowObservation, FlowTableConfig};
use miniips::packet::TransportProtocol;
use miniips::reassembly::ReassemblyEnd;
use miniips::rules::{DetectionDecision, RuleSet};

pub fn run(
    input: &Path,
    config: &Config,
    output: &mut dyn Write,
    errors: &mut dyn Write,
) -> Result<bool, Box<dyn Error>> {
    let rules = config
        .rules
        .as_deref()
        .map(RuleSet::load_file)
        .transpose()?;
    let mut engine = Engine::new(
        EngineConfig {
            flows: FlowTableConfig {
                max_entries: config.max_flows,
                idle_timeout_us: i64::try_from(config.flow_idle_timeout.as_micros())?,
            },
            tcp_stream_bytes: config.tcp_stream_bytes,
            tcp_memory_bytes: config.tcp_memory_bytes,
            rule_state_bytes: config.rule_state_bytes,
        },
        rules,
    )?;
    let (mut plain, mut logger) = match &config.log {
        Some(LogDestination::Stdout) => (None, Some(EventLogger::stdout(output))),
        Some(LogDestination::File(path)) => (Some(output), Some(EventLogger::file(path)?)),
        None => (Some(output), None),
    };

    let (reason, text_output_failed) =
        match inspect_capture(input, &mut engine, &mut logger, &mut plain, errors) {
            Ok(reason) => (reason, false),
            Err(error) => {
                let text_output_failed = error.is::<io::Error>();
                let message = if text_output_failed {
                    "Output stream failed.".to_owned()
                } else {
                    error.to_string()
                };
                let _ = writeln!(errors, "capture_error: {message}");
                if let Some(logger) = &mut logger {
                    publish_capture_error(logger, engine.stats().watermark_us, &message);
                }
                (EngineEnd::Aborted, text_output_failed)
            }
        };
    let finish = engine.finish(reason);
    if let Some(logger) = &mut logger {
        publish_finish(logger, &finish);
    }
    if let Some(output) = &mut plain {
        if finish.reason == EngineEnd::Eof {
            for ended in &finish.flows {
                for stream in ended.streams.iter().flatten() {
                    write_reassembly_events(*output, stream)?;
                }
            }
            write_summary(*output, &finish.stats)?;
        }
    } else {
        write_summary(errors, &finish.stats)?;
    }
    let mut log_complete = true;
    if let Some(logger) = &mut logger {
        log_complete = logger.finish();
        if !log_complete {
            writeln!(
                errors,
                "log_error: JSONL output failed; remaining inspection continued."
            )?;
        }
        let stats = logger.stats();
        writeln!(
            errors,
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
        )?;
    }
    if let Some(output) = plain.filter(|_| !text_output_failed) {
        output.flush()?;
    }
    errors.flush()?;
    Ok(finish.reason == EngineEnd::Eof && log_complete)
}

fn inspect_capture(
    input: &Path,
    engine: &mut Engine,
    logger: &mut Option<EventLogger<'_>>,
    plain: &mut Option<&mut dyn Write>,
    errors: &mut dyn Write,
) -> Result<EngineEnd, Box<dyn Error>> {
    let mut capture = OfflineCapture::open(input)?;
    while let Some(envelope) = capture.next_packet()? {
        let result = engine.inspect(envelope)?;
        if let Some(logger) = logger {
            publish_packet(logger, &result);
        }
        if let Some(output) = plain {
            write_plain_result(*output, &result)?;
        }
        if let Some(error) = result.parse_error {
            writeln!(
                errors,
                "parse_error packet={} reason={}",
                result.packet_number,
                error.as_str()
            )?;
        }
        if result.packet.is_some() && result.flow.is_none() {
            writeln!(
                errors,
                "flow_error packet={} reason=capacity_exceeded",
                result.packet_number
            )?;
        }
        if let Some(error) = &result.processing_error {
            let _ = writeln!(errors, "detection_error: {}", error.message);
            return Ok(EngineEnd::Aborted);
        }
    }
    Ok(EngineEnd::Eof)
}

fn write_plain_result(output: &mut dyn Write, result: &PacketResult) -> io::Result<()> {
    for ended in &result.expired {
        for stream in ended.streams.iter().flatten() {
            write_reassembly_events(output, stream)?;
        }
    }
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
            write_decision(output, result.packet_number, result.flow.as_ref(), decision)?;
        }
    }
    Ok(())
}

fn write_summary(output: &mut dyn Write, stats: &EngineStats) -> io::Result<()> {
    writeln!(
        output,
        "pcap_summary packets={} parsed={} skipped={}",
        stats.packets, stats.parsed, stats.skipped,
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
                "detection_summary packets={} events={} suppressed={} simulated_drops={} active={}",
                " state_bytes={} peak_state_bytes={} mode=pcap enforced=false"
            ),
            rules.packets_evaluated,
            rules.events_emitted,
            rules.suppressed,
            rules.drops,
            rules.active_flows,
            rules.state_bytes,
            rules.peak_state_bytes,
        )?;
    }
    Ok(())
}

fn write_decision(
    output: &mut dyn Write,
    packet: u64,
    flow: Option<&FlowObservation>,
    decision: &DetectionDecision,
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
                " message={} mode=pcap enforced=false"
            ),
            packet,
            flow_id,
            item.sid,
            item.action.as_str(),
            item.scope.as_str(),
            item.end_offset,
            encoded_message(&item.message),
        )?;
    }
    let terminal = decision
        .terminal_sid
        .map_or_else(|| "none".to_owned(), |sid| sid.to_string());
    writeln!(
        output,
        concat!(
            "decision packet={} action={} terminal_sid={} emitted={} suppressed={}",
            " stream_evaluated={} mode=pcap enforced=false"
        ),
        packet,
        decision.action.as_str(),
        terminal,
        decision.matches.len(),
        decision.suppressed,
        u8::from(decision.stream_evaluated),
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
