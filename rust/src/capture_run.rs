use std::error::Error;
use std::ffi::OsStr;
use std::io::{self, Write};
use std::path::Path;

use miniips::capture::OfflineCapture;
use miniips::cli::{Capture, Config, LogDestination};
use miniips::engine::{Engine, EngineConfig, EngineEnd, PacketResult};
use miniips::events::{
    CaptureMode, EventLogger, InlinePublication, LivePublication, publish_capture_error_in_mode,
    publish_finish, publish_inline_finish, publish_inline_verdict, publish_live_finish,
    publish_packet_in_mode, publish_queue_close_error,
};
use miniips::flow::FlowTableConfig;
use miniips::live::{LiveCapture, LiveStopReason, RunSignals};
use miniips::nfqueue::{InlineReceipt, NfqueueSource, QueueConfig};
use miniips::packet::PacketEnvelope;
use miniips::rules::RuleSet;

mod text;

pub fn run<'a>(
    config: &Config,
    signals: Option<&RunSignals>,
    output: &'a mut dyn Write,
    errors: &'a mut dyn Write,
) -> Result<bool, Box<dyn Error>> {
    let mode = match &config.capture {
        Capture::Pcap(_) => CaptureMode::Pcap,
        Capture::Live { .. } => CaptureMode::Live,
        Capture::Inline { .. } => CaptureMode::Inline,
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
    let (input_result, source) = match &config.capture {
        Capture::Pcap(path) => (
            run.read_file(path).map(|()| InputEnd::Eof),
            CaptureSource::File,
        ),
        Capture::Live {
            interface,
            packet_limit,
        } => {
            let mut device = None;
            let result = run.read_device(interface, *packet_limit, signals, &mut device);
            (
                result.map(InputEnd::Stopped),
                CaptureSource::Device { interface, device },
            )
        }
        Capture::Inline {
            queue_number,
            packet_limit,
        } => {
            let number = u32::from(*queue_number);
            let mut queue = None;
            let result = run.read_queue(number, *packet_limit, signals, &mut queue);
            (
                result.map(InputEnd::Stopped),
                CaptureSource::Queue { number, queue },
            )
        }
    };
    run.finish(input_result, source)
}

enum InputEnd {
    Eof,
    Stopped(LiveStopReason),
}

enum CaptureSource<'a> {
    File,
    Device {
        interface: &'a OsStr,
        device: Option<LiveCapture>,
    },
    Queue {
        number: u32,
        queue: Option<NfqueueSource>,
    },
}

#[derive(Debug, thiserror::Error)]
#[error("Inspection aborted after a detection error.")]
struct DetectionAbort;

struct Inspection<'a> {
    mode: CaptureMode,
    engine: Engine,
    plain: Option<&'a mut dyn Write>,
    logger: Option<EventLogger<'a>>,
    errors: &'a mut dyn Write,
    log_reported: bool,
}

impl Inspection<'_> {
    fn read_file(&mut self, path: &Path) -> Result<(), Box<dyn Error>> {
        let mut capture = OfflineCapture::open(path)?;
        while let Some(envelope) = capture.next_packet()? {
            self.inspect(envelope)?;
        }
        Ok(())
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

    fn read_queue(
        &mut self,
        number: u32,
        packet_limit: Option<u64>,
        signals: Option<&RunSignals>,
        source: &mut Option<NfqueueSource>,
    ) -> Result<LiveStopReason, Box<dyn Error>> {
        let queue = source.insert(NfqueueSource::open(QueueConfig {
            queue_num: number,
            enabled: true,
            max_pending: 1_024,
        })?);
        writeln!(self.errors, "inline_ready queue_num={number} mode=inline")?;
        self.errors.flush()?;
        queue.run(
            self,
            |run, envelope| run.engine.inspect(envelope),
            |run, result, receipt| run.after_verdict(number, result, receipt),
            || signals.and_then(RunSignals::stop_reason),
            packet_limit,
        )
    }

    fn inspect(&mut self, envelope: PacketEnvelope<'_>) -> Result<(), Box<dyn Error>> {
        let result = self.engine.inspect(envelope)?;
        if let Some(logger) = &mut self.logger {
            publish_packet_in_mode(logger, &result, self.mode);
        }
        if matches!(self.mode, CaptureMode::Live) {
            self.report_log_failure()?;
        }
        self.render_result(&result)
    }

    fn after_verdict(
        &mut self,
        number: u32,
        result: Option<&PacketResult>,
        receipt: &InlineReceipt,
    ) -> Result<(), Box<dyn Error>> {
        if let Some(logger) = &mut self.logger {
            if let Some(result) = result {
                publish_packet_in_mode(logger, result, self.mode);
            }
            publish_inline_verdict(logger, result, receipt, number);
        }
        self.report_log_failure()?;
        if let Some(output) = &mut self.plain {
            text::write_inline_verdict(*output, receipt)?;
        }
        if let Some(result) = result {
            self.render_result(result)?;
        }
        Ok(())
    }

    fn render_result(&mut self, result: &PacketResult) -> Result<(), Box<dyn Error>> {
        if let Some(output) = &mut self.plain {
            text::write_plain_result(*output, result, self.mode)?;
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
        input_result: Result<InputEnd, Box<dyn Error>>,
        mut source: CaptureSource<'_>,
    ) -> Result<bool, Box<dyn Error>> {
        let (mut reason, mut stopped, text_output_failed) = match input_result {
            Ok(InputEnd::Eof) => (EngineEnd::Eof, None, false),
            Ok(InputEnd::Stopped(stopped)) => (EngineEnd::Stopped, Some(stopped), false),
            Err(error) if error.is::<DetectionAbort>() => (EngineEnd::Aborted, None, false),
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
                (EngineEnd::Aborted, None, text_output_failed)
            }
        };
        let queue_stats = if let CaptureSource::Queue {
            queue: Some(queue), ..
        } = &mut source
        {
            if !queue.close() {
                reason = EngineEnd::Aborted;
                stopped = None;
                let _ = writeln!(self.errors, "queue_error: NFQUEUE close failed.");
                if let Some(logger) = &mut self.logger {
                    publish_queue_close_error(logger, self.engine.stats().watermark_us);
                }
            }
            Some(queue.stats())
        } else {
            None
        };
        let capture_stats = if let CaptureSource::Device {
            device: Some(device),
            ..
        } = &source
        {
            Some(device.snapshot_stats())
        } else {
            None
        };
        let stop_reason = stopped.map_or("error", LiveStopReason::as_str);
        let finish = self.engine.finish(reason);
        if let Some(logger) = &mut self.logger {
            match &source {
                CaptureSource::File => publish_finish(logger, &finish),
                CaptureSource::Device { interface, .. } => {
                    publish_live_finish(
                        logger,
                        &finish,
                        &LivePublication {
                            interface: &interface.to_string_lossy(),
                            capture: capture_stats.as_ref(),
                            run_complete: stopped.is_some(),
                            stop_reason,
                        },
                    );
                }
                CaptureSource::Queue { number, .. } => {
                    publish_inline_finish(
                        logger,
                        &finish,
                        &InlinePublication {
                            queue_num: *number,
                            queue: queue_stats.as_ref(),
                            run_complete: stopped.is_some(),
                            stop_reason,
                        },
                    );
                }
            }
        }
        if let Some(output) = &mut self.plain {
            if finish.reason != EngineEnd::Aborted {
                text::write_ended_streams(*output, &finish.flows)?;
                text::write_summary(*output, &finish.stats, self.mode)?;
            }
        } else {
            text::write_summary(self.errors, &finish.stats, self.mode)?;
        }
        if !text_output_failed {
            let output = self.plain.as_deref_mut().unwrap_or(self.errors);
            if let Some(stats) = &capture_stats {
                text::write_capture_summary(output, stats, stop_reason)?;
            }
            if let Some(stats) = &queue_stats {
                text::write_queue_summary(output, stats)?;
            }
        }
        let mut log_complete = true;
        if let Some(logger) = &mut self.logger {
            log_complete = logger.finish();
            let stats = logger.stats();
            self.report_log_failure()?;
            text::write_logger_summary(self.errors, &stats, log_complete)?;
        }
        if let Some(output) = self.plain.filter(|_| !text_output_failed) {
            output.flush()?;
        }
        self.errors.flush()?;
        Ok(finish.reason != EngineEnd::Aborted && log_complete)
    }
}
