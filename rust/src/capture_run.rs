use std::error::Error;
use std::ffi::OsStr;
use std::io::{self, Write};
use std::path::Path;

use miniips::ai::Client;
use miniips::capture::OfflineCapture;
use miniips::cli::{Capture, Config, LogDestination, LogProfile};
use miniips::engine::{Engine, EngineConfig, EngineEnd, FinishResult, PacketResult};
use miniips::events::{
    CaptureMode, EventLogger, InlinePublication, LivePublication, LogOpenError,
    publish_capture_error_in_mode, publish_finish, publish_inline_finish, publish_inline_verdict,
    publish_live_finish, publish_packet_in_mode, publish_queue_close_error,
};
use miniips::flow::FlowTableConfig;
use miniips::live::{CaptureStats, LiveCapture, LiveStopReason, RunSignals};
use miniips::nfqueue::{InlineReceipt, NfqueueSource, QueueConfig, QueueStats};
use miniips::packet::PacketEnvelope;
use miniips::rules::{RuleLoadError, RuleSet};

mod text;

pub fn run<'a>(
    config: &Config,
    signals: Option<&RunSignals>,
    output: &'a mut dyn Write,
    errors: &'a mut dyn Write,
) -> Result<bool, RunError> {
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
                idle_timeout_us: i64::try_from(config.flow_idle_timeout.as_micros())
                    .map_err(RunError::capture)?,
            },
            tcp_stream_bytes: config.tcp_stream_bytes,
            tcp_memory_bytes: config.tcp_memory_bytes,
            rule_state_bytes: config.rule_state_bytes,
        },
        rules,
    )
    .map_err(RunError::Capture)?;
    let engine = if config.tcp_grow {
        engine.with_growing_tcp()
    } else {
        engine
    };
    let (plain, mut logger) = match &config.log {
        Some(LogDestination::Stdout) => (None, Some(EventLogger::stdout(output))),
        Some(LogDestination::File(path)) => (Some(output), Some(EventLogger::file(path)?)),
        None => (Some(output), None),
    };

    if config.log_profile == LogProfile::Review
        && let Some(log) = &mut logger
    {
        log.enable_review();
    }

    let mut run = Inspection {
        ai: config
            .ai_socket
            .as_ref()
            .map(|path| Client::new(mode, config.ai_mode, path.clone())),
        mode,
        engine,
        plain,
        logger,
        errors,
        log_reported: false,
    };
    let (input_result, handle) = match &config.capture {
        Capture::Pcap(path) => (run.read_file(path).map(|()| None), None),
        Capture::Live {
            interface,
            packet_limit,
        } => {
            let mut device = None;
            let result = run.read_device(interface, *packet_limit, signals, &mut device);
            (result.map(Some), device.map(CaptureHandle::Device))
        }
        Capture::Inline {
            queue_number,
            packet_limit,
        } => {
            let mut queue = None;
            let result = run.read_queue(*queue_number, *packet_limit, signals, &mut queue);
            (result.map(Some), queue.map(CaptureHandle::Queue))
        }
    };
    run.finish(input_result, &config.capture, handle)
}

enum CaptureHandle {
    Device(LiveCapture),
    Queue(NfqueueSource),
}

#[derive(Debug, thiserror::Error)]
pub(super) enum RunError {
    #[error(transparent)]
    Rules(#[from] RuleLoadError),
    #[error(transparent)]
    Log(#[from] LogOpenError),
    #[error(transparent)]
    Output(#[from] io::Error),
    #[error(transparent)]
    Capture(Box<dyn Error>),
    #[error("Inspection aborted after a detection error.")]
    DetectionAbort,
}

impl RunError {
    pub(super) fn capture(error: impl Error + 'static) -> Self {
        Self::Capture(Box::new(error))
    }

    fn from_callback(error: Box<dyn Error>) -> Self {
        // The input readers carry callback failures through a boxed error boundary.
        match error.downcast::<Self>() {
            Ok(error) => *error,
            Err(error) => Self::Capture(error),
        }
    }
}

struct Inspection<'a> {
    ai: Option<Client>,
    mode: CaptureMode,
    engine: Engine,
    plain: Option<&'a mut dyn Write>,
    logger: Option<EventLogger<'a>>,
    errors: &'a mut dyn Write,
    log_reported: bool,
}

impl Inspection<'_> {
    fn read_file(&mut self, path: &Path) -> Result<(), RunError> {
        let mut capture = OfflineCapture::open(path).map_err(RunError::capture)?;
        while let Some(envelope) = capture.next_packet().map_err(RunError::capture)? {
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
    ) -> Result<LiveStopReason, RunError> {
        let capture =
            source.insert(LiveCapture::open(interface, packet_limit).map_err(RunError::capture)?);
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
        capture
            .run_with_idle(
                |event| match event {
                    Some(envelope) => self.inspect(envelope).map_err(Into::into),
                    None => {
                        self.poll_ai();
                        Ok(())
                    }
                },
                || signals.and_then(RunSignals::stop_reason),
            )
            .map(|result| result.reason)
            .map_err(RunError::from_callback)
    }

    fn read_queue(
        &mut self,
        number: u16,
        packet_limit: Option<u64>,
        signals: Option<&RunSignals>,
        source: &mut Option<NfqueueSource>,
    ) -> Result<LiveStopReason, RunError> {
        let number = u32::from(number);
        let queue = source.insert(
            NfqueueSource::open(QueueConfig {
                queue_num: number,
                enabled: true,
                max_pending: 1_024,
            })
            .map_err(RunError::capture)?,
        );
        writeln!(self.errors, "inline_ready queue_num={number} mode=inline")?;
        self.errors.flush()?;
        queue
            .run_with_tick(
                self,
                |run, envelope| run.engine.inspect(envelope),
                |run, result, receipt| {
                    run.write_packet_result(result, Some((receipt, number)))
                        .map_err(Into::into)
                },
                |run| {
                    run.poll_ai();
                    signals.and_then(RunSignals::stop_reason)
                },
                packet_limit,
            )
            .map_err(RunError::from_callback)
    }

    fn poll_ai(&mut self) {
        if let (Some(client), Some(log)) = (&mut self.ai, &mut self.logger) {
            client.poll(log);
        }
    }

    fn inspect(&mut self, envelope: PacketEnvelope<'_>) -> Result<(), RunError> {
        let result = self.engine.inspect(envelope).map_err(RunError::Capture)?;
        self.write_packet_result(Some(&result), None)
    }

    fn write_packet_result(
        &mut self,
        result: Option<&PacketResult>,
        inline_verdict: Option<(&InlineReceipt, u32)>,
    ) -> Result<(), RunError> {
        if let Some(logger) = &mut self.logger {
            if let Some(result) = result {
                publish_packet_in_mode(logger, result, self.mode);
            }
            if let Some((receipt, number)) = inline_verdict {
                publish_inline_verdict(logger, result, receipt, number);
            }
            if let (Some(ai), Some(packet)) = (&mut self.ai, result) {
                ai.observe(packet, logger);
            }
        }
        if self.mode != CaptureMode::Pcap {
            self.report_log_failure()?;
        }
        if let (Some(output), Some((receipt, _))) = (&mut self.plain, inline_verdict) {
            text::write_inline_verdict(*output, receipt)?;
        }
        if let Some(result) = result {
            self.render_result(result)?;
        }
        Ok(())
    }

    fn render_result(&mut self, result: &PacketResult) -> Result<(), RunError> {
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
            return Err(RunError::DetectionAbort);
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
        input_result: Result<Option<LiveStopReason>, RunError>,
        capture: &Capture,
        mut handle: Option<CaptureHandle>,
    ) -> Result<bool, RunError> {
        let (mut reason, mut stopped, text_output_failed) = self.finish_input(input_result);
        let (capture_stats, queue_stats) = match &mut handle {
            Some(CaptureHandle::Device(device)) => (Some(device.snapshot_stats()), None),
            Some(CaptureHandle::Queue(queue)) => {
                if !queue.close() {
                    reason = EngineEnd::Aborted;
                    stopped = None;
                }
                let stats = queue.stats();
                if stats.close_errors != 0 {
                    let _ = writeln!(self.errors, "queue_error: NFQUEUE close failed.");
                    if let Some(logger) = &mut self.logger {
                        publish_queue_close_error(logger, self.engine.stats().watermark_us);
                    }
                }
                (None, Some(stats))
            }
            None => (None, None),
        };
        let finish = self.engine.finish(reason);
        if let (Some(ai), Some(log)) = (self.ai.take(), &mut self.logger) {
            ai.finish(&finish, log);
        }

        let summary_result = self.write_finish_results(
            &finish,
            capture,
            capture_stats.as_ref(),
            queue_stats.as_ref(),
            stopped,
            text_output_failed,
        );
        // Finalize JSONL even when writing the console summary failed.
        let log_result = self.finish_log();
        summary_result?;
        let log_complete = log_result?;
        if let Some(output) = self.plain.filter(|_| !text_output_failed) {
            output.flush()?;
        }
        self.errors.flush()?;
        Ok(finish.reason != EngineEnd::Aborted && log_complete)
    }

    fn finish_input(
        &mut self,
        input_result: Result<Option<LiveStopReason>, RunError>,
    ) -> (EngineEnd, Option<LiveStopReason>, bool) {
        let error = match input_result {
            Ok(None) => return (EngineEnd::Eof, None, false),
            Ok(Some(stopped)) => return (EngineEnd::Stopped, Some(stopped), false),
            Err(RunError::DetectionAbort) => return (EngineEnd::Aborted, None, false),
            Err(error) => error,
        };
        let text_output_failed = matches!(error, RunError::Output(_));
        let message = if text_output_failed {
            "Output stream failed.".to_owned()
        } else {
            error.to_string()
        };
        let _ = writeln!(self.errors, "capture_error: {message}");
        if let Some(logger) = &mut self.logger {
            let watermark = self.engine.stats().watermark_us;
            publish_capture_error_in_mode(logger, watermark, &message, self.mode);
        }
        (EngineEnd::Aborted, None, text_output_failed)
    }

    fn write_finish_results(
        &mut self,
        finish: &FinishResult,
        capture: &Capture,
        capture_stats: Option<&CaptureStats>,
        queue_stats: Option<&QueueStats>,
        stopped: Option<LiveStopReason>,
        text_output_failed: bool,
    ) -> io::Result<()> {
        let stop_reason = stopped.map_or("error", LiveStopReason::as_str);
        if let Some(logger) = &mut self.logger {
            match capture {
                Capture::Pcap(_) => publish_finish(logger, finish),
                Capture::Live { interface, .. } => publish_live_finish(
                    logger,
                    finish,
                    &LivePublication {
                        interface: &interface.to_string_lossy(),
                        capture: capture_stats,
                        run_complete: stopped.is_some(),
                        stop_reason,
                    },
                ),
                Capture::Inline { queue_number, .. } => publish_inline_finish(
                    logger,
                    finish,
                    &InlinePublication {
                        queue_num: u32::from(*queue_number),
                        queue: queue_stats,
                        run_complete: stopped.is_some(),
                        stop_reason,
                    },
                ),
            }
        }
        match self.plain.as_deref_mut() {
            Some(output) if finish.reason != EngineEnd::Aborted => {
                text::write_ended_streams(output, &finish.flows)?;
                text::write_summary(output, &finish.stats, self.mode)?;
            }
            None => text::write_summary(self.errors, &finish.stats, self.mode)?,
            Some(_) => {}
        }
        if !text_output_failed {
            let output = self.plain.as_deref_mut().unwrap_or(self.errors);
            if let Some(stats) = capture_stats {
                text::write_capture_summary(output, stats, stop_reason)?;
            }
            if let Some(stats) = queue_stats {
                text::write_queue_summary(output, stats)?;
            }
        }
        Ok(())
    }

    fn finish_log(&mut self) -> io::Result<bool> {
        let Some(logger) = &mut self.logger else {
            return Ok(true);
        };
        let complete = logger.finish();
        let stats = logger.stats();
        self.report_log_failure()?;
        text::write_logger_summary(self.errors, &stats, complete)?;
        Ok(complete)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FailingOutput {
        fail_on_write: bool,
    }

    impl Write for FailingOutput {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if self.fail_on_write {
                Err(io::Error::other("cannot write final summary"))
            } else {
                Ok(bytes.len())
            }
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::other("cannot flush log"))
        }
    }

    #[test]
    fn final_summary_failure_reports_logger_finish_and_keeps_first_error() {
        let mut plain = FailingOutput {
            fail_on_write: true,
        };
        let mut log = FailingOutput {
            fail_on_write: false,
        };
        let mut errors = Vec::new();
        let inspection = Inspection {
            ai: None,
            mode: CaptureMode::Pcap,
            engine: Engine::new(
                EngineConfig {
                    flows: FlowTableConfig::default(),
                    tcp_stream_bytes: 64,
                    tcp_memory_bytes: 1024,
                    rule_state_bytes: 64,
                },
                None,
            )
            .unwrap(),
            plain: Some(&mut plain),
            logger: Some(EventLogger::stdout(&mut log)),
            errors: &mut errors,
            log_reported: false,
        };

        let error = inspection
            .finish(Ok(None), &Capture::Pcap(Default::default()), None)
            .unwrap_err();

        assert_eq!(error.to_string(), "cannot write final summary");
        let diagnostics = String::from_utf8(errors).unwrap();
        assert!(diagnostics.contains("logger_summary"), "{diagnostics}");
        assert!(diagnostics.contains("io_errors=1"), "{diagnostics}");
        assert!(diagnostics.contains("log_complete=0"), "{diagnostics}");
    }
}
