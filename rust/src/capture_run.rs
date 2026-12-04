use std::error::Error;
use std::ffi::OsStr;
use std::fmt::{self, Write as _};
use std::io::{self, Write};
use std::net::Ipv4Addr;
use std::path::Path;

use miniips::capture::OfflineCapture;
use miniips::cli::{Capture, Config, LogDestination};
use miniips::engine::{
    Engine, EngineConfig, EngineEnd, EngineStats, PacketMetadata, PacketResult, StreamSummary,
};
use miniips::events::{
    CaptureMode, EventLogger, LivePublication, publish_capture_error_in_mode, publish_finish,
    publish_live_finish, publish_packet_in_mode,
};
use miniips::flow::{FlowObservation, FlowTableConfig};
use miniips::live::{CaptureStats, LiveCapture, LiveStopReason, RunSignals};
use miniips::packet::{PacketEnvelope, TransportProtocol};
use miniips::reassembly::ReassemblyEnd;
use miniips::rules::{DetectionDecision, RuleSet};

pub fn run<'a>(
    config: &Config,
    signals: Option<&RunSignals>,
    output: &'a mut dyn Write,
    errors: &'a mut dyn Write,
) -> Result<bool, Box<dyn Error>> {
    let mode = match &config.capture {
        Capture::Pcap(_) => CaptureMode::Pcap,
        Capture::Live { .. } => CaptureMode::Live,
        Capture::Inline { .. } => {
            return Err("capture mode is unavailable in this Rust build.".into());
        }
    };
    let rules = config
        .rules
        .as_deref()
        .map(RuleSet::load_file)
        .transpose()?;
    let engine = Engine::new(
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
    let (plain, logger) = match &config.log {
        Some(LogDestination::Stdout) => (None, Some(EventLogger::stdout(output))),
        Some(LogDestination::File(path)) => (Some(output), Some(EventLogger::file(path)?)),
        None => (Some(output), None),
    };

    let mut run = Inspection {
        mode,
        engine,
        plain,
        logger,
        errors,
        log_reported: false,
    };
    let mut source = None;
    let mut stopped = None;
    let (input_result, interface) = match &config.capture {
        Capture::Pcap(path) => (run.read_file(path), None),
        Capture::Live {
            interface,
            packet_limit,
        } => {
            let result = run
                .read_device(interface, *packet_limit, signals, &mut source)
                .map(|reason| {
                    stopped = Some(reason);
                    EngineEnd::Stopped
                });
            (result, Some(interface.to_string_lossy()))
        }
        Capture::Inline { .. } => unreachable!("capture mode rejected before setup"),
    };
    let capture = source.as_ref().map(LiveCapture::snapshot_stats);
    let live = interface.as_deref().map(|interface| LivePublication {
        interface,
        capture: capture.as_ref(),
        run_complete: stopped.is_some(),
        stop_reason: stopped.map_or("error", LiveStopReason::as_str),
    });
    run.finish(input_result, live.as_ref())
}

#[derive(Debug)]
struct DetectionAbort;

impl fmt::Display for DetectionAbort {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Inspection aborted after a detection error.")
    }
}

impl Error for DetectionAbort {}

struct Inspection<'a> {
    mode: CaptureMode,
    engine: Engine,
    plain: Option<&'a mut dyn Write>,
    logger: Option<EventLogger<'a>>,
    errors: &'a mut dyn Write,
    log_reported: bool,
}

impl Inspection<'_> {
    fn read_file(&mut self, path: &Path) -> Result<EngineEnd, Box<dyn Error>> {
        let mut capture = OfflineCapture::open(path)?;
        while let Some(envelope) = capture.next_packet()? {
            self.inspect(envelope)?;
        }
        Ok(EngineEnd::Eof)
    }

    fn read_device(
        &mut self,
        interface: &OsStr,
        packet_limit: Option<u64>,
        signals: Option<&RunSignals>,
        source: &mut Option<LiveCapture>,
    ) -> Result<LiveStopReason, Box<dyn Error>> {
        let capture = source.insert(LiveCapture::open(interface, packet_limit)?);
        if !capture.activation_warning().is_empty() {
            writeln!(
                self.errors,
                "capture_warning: {}",
                capture.activation_warning()
            )?;
        }
        self.errors.write_all(b"live_ready interface=")?;
        self.errors.write_all(interface.as_encoded_bytes())?;
        self.errors.write_all(b" mode=live enforced=false\n")?;
        self.errors.flush()?;
        let result = capture.run(
            |envelope| self.inspect(envelope),
            || signals.and_then(RunSignals::stop_reason),
        )?;
        Ok(result.reason)
    }

    fn inspect(&mut self, envelope: PacketEnvelope<'_>) -> Result<(), Box<dyn Error>> {
        let result = self.engine.inspect(envelope)?;
        if let Some(logger) = &mut self.logger {
            publish_packet_in_mode(logger, &result, self.mode);
        }
        if matches!(self.mode, CaptureMode::Live) {
            self.report_log_failure()?;
        }
        if let Some(output) = &mut self.plain {
            write_plain_result(*output, &result, self.mode)?;
        }
        if let Some(error) = result.parse_error {
            writeln!(
                self.errors,
                "parse_error packet={} reason={}",
                result.packet_number,
                error.as_str()
            )?;
        }
        if result.packet.is_some() && result.flow.is_none() {
            writeln!(
                self.errors,
                "flow_error packet={} reason=capacity_exceeded",
                result.packet_number
            )?;
        }
        if let Some(error) = &result.processing_error {
            let _ = writeln!(self.errors, "detection_error: {}", error.message);
            return Err(DetectionAbort.into());
        }
        Ok(())
    }

    fn report_log_failure(&mut self) -> io::Result<()> {
        if !self.log_reported && self.logger.as_ref().is_some_and(EventLogger::failed) {
            self.log_reported = true;
            writeln!(
                self.errors,
                "log_error: JSONL output failed; remaining inspection continued."
            )?;
            self.errors.flush()?;
        }
        Ok(())
    }

    fn finish(
        mut self,
        input_result: Result<EngineEnd, Box<dyn Error>>,
        live: Option<&LivePublication<'_>>,
    ) -> Result<bool, Box<dyn Error>> {
        let (reason, text_output_failed) = match input_result {
            Ok(reason) => (reason, false),
            Err(error) if error.is::<DetectionAbort>() => (EngineEnd::Aborted, false),
            Err(error) => {
                let text_output_failed = error.is::<io::Error>();
                let message = if text_output_failed {
                    "Output stream failed.".to_owned()
                } else {
                    error.to_string()
                };
                let _ = writeln!(self.errors, "capture_error: {message}");
                if let Some(logger) = &mut self.logger {
                    publish_capture_error_in_mode(
                        logger,
                        self.engine.stats().watermark_us,
                        &message,
                        self.mode,
                    );
                }
                (EngineEnd::Aborted, text_output_failed)
            }
        };
        let finish = self.engine.finish(reason);
        if let Some(logger) = &mut self.logger {
            if let Some(live) = live {
                publish_live_finish(logger, &finish, live);
            } else {
                publish_finish(logger, &finish);
            }
        }
        if let Some(output) = &mut self.plain {
            if finish.reason != EngineEnd::Aborted {
                for ended in &finish.flows {
                    for stream in ended.streams.iter().flatten() {
                        write_reassembly_events(*output, stream)?;
                    }
                }
                write_summary(*output, &finish.stats, self.mode)?;
            }
        } else {
            write_summary(self.errors, &finish.stats, self.mode)?;
        }
        if let Some(live) = live
            && let Some(stats) = live.capture
            && !text_output_failed
        {
            let output = self.plain.as_deref_mut().unwrap_or(self.errors);
            write_capture_summary(output, stats, live.stop_reason)?;
        }
        let mut log_complete = true;
        if let Some(logger) = &mut self.logger {
            log_complete = logger.finish();
            let stats = logger.stats();
            self.report_log_failure()?;
            writeln!(
                self.errors,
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
        if let Some(output) = self.plain.filter(|_| !text_output_failed) {
            output.flush()?;
        }
        self.errors.flush()?;
        Ok(finish.reason != EngineEnd::Aborted && log_complete)
    }
}

fn write_capture_summary(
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

fn write_plain_result(
    output: &mut dyn Write,
    result: &PacketResult,
    mode: CaptureMode,
) -> io::Result<()> {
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

fn write_summary(output: &mut dyn Write, stats: &EngineStats, mode: CaptureMode) -> io::Result<()> {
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
                "detection_summary packets={} events={} suppressed={} simulated_drops={} active={}",
                " state_bytes={} peak_state_bytes={} mode={} enforced=false"
            ),
            rules.packets_evaluated,
            rules.events_emitted,
            rules.suppressed,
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
