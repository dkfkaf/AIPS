use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::sync::atomic::{AtomicUsize, Ordering};

use miniips::engine::{
    Engine, EngineConfig, EngineEnd, FinishResult, FlowEnd, FlowEndReason, PacketMetadata,
    PacketResult,
};
use miniips::events::{
    CaptureMode, EventLogger, InlinePublication, LivePublication, publish_capture_error,
    publish_capture_error_in_mode, publish_inline_finish, publish_inline_verdict,
    publish_live_finish, publish_packet_in_mode, publish_queue_close_error,
};
use miniips::flow::{
    FlowDirection, FlowEndpoint, FlowKey, FlowObservation, FlowSnapshot, FlowTableConfig,
};
use miniips::live::CaptureStats;
use miniips::nfqueue::{InlineReceipt, QueueAction, QueueStats, VerdictReason};
use miniips::packet::TransportProtocol;
use miniips::rules::{DetectionAction, DetectionDecision};
use serde_json::Value;

#[test]
fn jsonl_escapes_each_record_and_distinguishes_unknown_times() {
    let mut output = Vec::new();
    {
        let mut logger = EventLogger::stdout(&mut output);
        publish_capture_error(&mut logger, Some(951_782_401_000_007), "메시지\u{7f}\n𐐀");
        publish_capture_error(&mut logger, Some(i64::MAX), "out of range");
        publish_capture_error(&mut logger, None, "unknown");
        assert!(logger.finish());
    }
    let text = String::from_utf8(output).unwrap();
    assert!(text.is_ascii());
    assert!(text.contains(r"\u007f\n\ud801\udc00"));
    let rows: Vec<Value> = text
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0]["message"], "메시지\u{7f}\n𐐀");
    assert_eq!(rows[0]["event_type"], "engine_error");
    assert_eq!(rows[0]["timestamp"], "2000-02-29T00:00:01.000007Z");
    assert_eq!(rows[0]["timestamp_status"], "capture");
    assert_eq!(rows[0]["enforced"], false);
    assert_eq!(rows[1]["timestamp_status"], "out_of_range");
    assert_eq!(rows[1]["timestamp_us"], i64::MAX);
    assert!(rows[1]["timestamp"].is_null());
    assert_eq!(rows[2]["timestamp_status"], "unknown");
    assert!(rows[2]["timestamp_us"].is_null());
}

#[test]
fn jsonl_preserves_exact_utc_timestamp_boundaries() {
    let cases = [
        (-1, None),
        (0, Some("1970-01-01T00:00:00.000000Z")),
        (253_402_300_799_999_999, Some("9999-12-31T23:59:59.999999Z")),
        (253_402_300_800_000_000, None),
    ];
    for (micros, expected) in cases {
        let mut output = Vec::new();
        {
            let mut logger = EventLogger::stdout(&mut output);
            publish_capture_error(&mut logger, Some(micros), "timestamp");
            assert!(logger.finish());
        }
        let row: Value = serde_json::from_slice(&output).unwrap();
        let status = if expected.is_some() {
            "capture"
        } else {
            "out_of_range"
        };
        assert_eq!(row["timestamp"], Value::from(expected), "{micros}");
        assert_eq!(row["timestamp_us"], micros);
        assert_eq!(row["timestamp_status"], status);
    }
}

#[test]
fn log_failure_latches_after_a_partial_write() {
    struct PartialWriter(Vec<u8>);
    impl Write for PartialWriter {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if !self.0.is_empty() {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            self.0.extend_from_slice(&bytes[..20]);
            Ok(20)
        }
        fn flush(&mut self) -> io::Result<()> {
            panic!("a failed logger must skip flushing a borrowed stream")
        }
    }

    let mut output = PartialWriter(Vec::new());
    {
        let mut logger = EventLogger::stdout(&mut output);
        publish_capture_error(&mut logger, None, "first event");
        assert!(logger.failed());
        publish_capture_error(&mut logger, None, "later event");
        assert!(!logger.finish());
        assert!(!logger.finish());
        let stats = logger.stats();
        assert_eq!(stats.attempted, 2);
        assert_eq!(stats.written, 0);
        assert_eq!(stats.failed_events, 1);
        assert_eq!(stats.dropped, 1);
        assert_eq!(stats.io_errors, 1);
    }
    assert_eq!(output.0.len(), 20);
}

#[test]
fn flush_failure_is_counted_once() {
    struct FailedFlush;
    impl Write for FailedFlush {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Err(io::ErrorKind::BrokenPipe.into())
        }
    }

    let mut output = FailedFlush;
    let mut logger = EventLogger::stdout(&mut output);
    publish_capture_error(&mut logger, None, "event");
    assert!(!logger.failed());
    assert!(!logger.finish());
    assert!(!logger.finish());
    let stats = logger.stats();
    assert_eq!(stats.written, 1);
    assert_eq!(stats.failed_events, 0);
    assert_eq!(stats.io_errors, 1);
    assert!(stats.finished);
}

#[test]
fn logs_are_private_and_file_creation_preserves_existing_targets() {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let directory = std::env::temp_dir().join(format!(
        "miniips-event-test-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&directory).unwrap();

    let log = directory.join("log.jsonl");
    let mut logger = EventLogger::file(&log).unwrap();
    publish_capture_error(&mut logger, None, "original event");
    assert!(logger.finish());
    let original = fs::read(&log).unwrap();
    assert_eq!(
        fs::metadata(&log).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let symbolic = directory.join("symbolic");
    let hard_link = directory.join("hard-link");
    symlink(&log, &symbolic).unwrap();
    fs::hard_link(&log, &hard_link).unwrap();
    for existing in [&log, &symbolic, &hard_link] {
        assert!(EventLogger::file(existing).is_err());
        assert_eq!(fs::read(existing).unwrap(), original);
    }
    for existing in [&symbolic, &hard_link, &log] {
        fs::remove_file(existing).unwrap();
    }
    fs::remove_dir(directory).unwrap();
}

fn empty_finish(reason: EngineEnd) -> FinishResult {
    let config = EngineConfig {
        flows: FlowTableConfig::default(),
        tcp_stream_bytes: 64,
        tcp_memory_bytes: 4_096,
        rule_state_bytes: 4_096,
    };
    Engine::new(config, None).unwrap().finish(reason)
}

#[test]
fn live_events_record_simulated_decisions_and_finish_metadata() {
    let source = FlowEndpoint {
        ip: 0x0a00_0001,
        port: 1000,
    };
    let destination = FlowEndpoint {
        ip: 0x0a00_0002,
        port: 2000,
    };
    let flow = FlowSnapshot {
        flow_id: 1,
        key: FlowKey {
            low: source,
            high: destination,
            protocol: TransportProtocol::Udp,
        },
        first_source: source,
        first_seen_us: 1,
        last_seen_us: 1,
        fwd: Default::default(),
        bwd: Default::default(),
        tcp_state: None,
    };
    let result = PacketResult {
        packet_number: 1,
        captured_at_us: 1,
        captured_bytes: 42,
        watermark_us: 1,
        original_bytes: 42,
        rules_enabled: true,
        packet: Some(PacketMetadata {
            captured_at_us: 1,
            src_ip: source.ip,
            src_port: source.port,
            dst_ip: destination.ip,
            dst_port: destination.port,
            ip_total_length: 28,
            ip_header_bytes: 20,
            transport_header_bytes: 8,
            payload_bytes: 0,
            protocol: TransportProtocol::Udp,
            tcp: None,
        }),
        flow: Some(FlowObservation {
            flow,
            direction: FlowDirection::Forward,
            created: true,
        }),
        reassembly: None,
        decision: Some(DetectionDecision {
            action: DetectionAction::Drop,
            terminal_sid: Some(7),
            ..DetectionDecision::default()
        }),
        parse_error: None,
        processing_error: None,
        expired: Vec::new(),
    };
    let mut finish = empty_finish(EngineEnd::Stopped);
    finish.flows.push(FlowEnd {
        flow,
        reason: FlowEndReason::Stopped,
        streams: [None, None],
    });
    finish.stats.rules.drops = 1;
    let capture = CaptureStats {
        available: true,
        received: 42,
        dropped: 0,
        interface_dropped: 1,
        counter_bits: 32,
        error: String::new(),
    };
    let mut output = Vec::new();
    {
        let mut logger = EventLogger::stdout(&mut output);
        publish_packet_in_mode(&mut logger, &result, CaptureMode::Live);
        publish_live_finish(
            &mut logger,
            &finish,
            &LivePublication {
                interface: "ids-test",
                capture: Some(&capture),
                run_complete: true,
                stop_reason: "packet_limit",
            },
        );
        assert!(logger.finish());
    }
    let rows: Vec<Value> = output
        .split(|&byte| byte == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| serde_json::from_slice(line).unwrap())
        .collect();
    assert_eq!(rows.len(), 4);
    assert!(
        rows.iter()
            .all(|row| row["mode"] == "live" && row["enforced"] == false)
    );
    assert_eq!(rows[0]["reason"], "created");
    assert_eq!(
        rows[0]["fwd"],
        serde_json::json!({
            "packets": 0, "bytes": 0, "iat_sum_us": 0, "iat_samples": 0,
            "syn": 0, "ack": 0, "fin": 0, "rst": 0, "psh": 0
        })
    );
    assert!(rows[0].get("reassembly").is_none());
    assert_eq!(rows[1]["event_type"], "verdict");
    assert_eq!(rows[1]["action"], "drop");
    assert_eq!(rows[1]["sid"], 7);
    assert_eq!(rows[2]["reason"], "stopped");
    assert_eq!(rows[2]["reassembly"], serde_json::json!([]));
    let stats = &rows[3];
    assert_eq!(stats["interface"], "ids-test");
    assert_eq!(stats["stop_reason"], "packet_limit");
    assert_eq!(stats["run_complete"], true);
    assert_eq!(stats["capture_complete"], false);
    assert_eq!(stats["simulated_drop_packets"], 1);
    assert_eq!(stats["actual_drop_packets"], 0);
    assert_eq!(
        stats["capture_stats"],
        serde_json::json!({
            "status": "available", "ps_recv": 42, "ps_drop": 0, "ps_ifdrop": 1,
            "ifdrop_availability": "platform_dependent", "counter_bits": 32,
            "sample": "before_close", "error": "",
        })
    );
}

#[test]
fn live_log_distinguishes_unopened_capture_from_unavailable_counters() {
    let finish = empty_finish(EngineEnd::Aborted);
    let unavailable = CaptureStats {
        counter_bits: 32,
        error: "statistics unavailable".into(),
        ..CaptureStats::default()
    };
    let mut output = Vec::new();
    {
        let mut logger = EventLogger::stdout(&mut output);
        publish_capture_error_in_mode(
            &mut logger,
            None,
            "Cannot open the capture.",
            CaptureMode::Live,
        );
        for capture in [None, Some(&unavailable)] {
            publish_live_finish(
                &mut logger,
                &finish,
                &LivePublication {
                    interface: "ids-test",
                    capture,
                    run_complete: false,
                    stop_reason: "error",
                },
            );
        }
        assert!(logger.finish());
    }
    let rows: Vec<Value> = output
        .split(|&byte| byte == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| serde_json::from_slice(line).unwrap())
        .collect();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0]["mode"], "live");
    assert_eq!(rows[0]["event_type"], "engine_error");
    assert_eq!(rows[1]["capture_stats"]["status"], "not_open");
    assert!(rows[1]["capture_stats"]["counter_bits"].is_null());
    assert_eq!(rows[2]["capture_stats"]["status"], "unavailable");
    assert_eq!(rows[2]["capture_stats"]["counter_bits"], 32);
    assert!(rows[2]["capture_stats"]["ps_recv"].is_null());
    assert_eq!(rows[2]["capture_stats"]["error"], "statistics unavailable");
}

#[test]
fn inline_logs_only_confirmed_verdicts_as_enforced() {
    let result = PacketResult {
        packet_number: 2,
        captured_at_us: 40,
        captured_bytes: 28,
        watermark_us: 40,
        original_bytes: 28,
        rules_enabled: true,
        packet: Some(PacketMetadata {
            captured_at_us: 40,
            src_ip: 0x0a00_0001,
            dst_ip: 0x0a00_0002,
            src_port: 1000,
            dst_port: 2000,
            ip_total_length: 28,
            ip_header_bytes: 20,
            transport_header_bytes: 8,
            payload_bytes: 0,
            protocol: TransportProtocol::Udp,
            tcp: None,
        }),
        flow: None,
        reassembly: None,
        decision: Some(DetectionDecision {
            action: DetectionAction::Drop,
            terminal_sid: Some(7),
            ..DetectionDecision::default()
        }),
        parse_error: None,
        processing_error: None,
        expired: Vec::new(),
    };
    let receipt = InlineReceipt {
        id: 5,
        delivery_number: 2,
        received_at_us: 42,
        action: QueueAction::Drop,
        reason: VerdictReason::Decision,
        attempted: true,
        sent: true,
        fallback: false,
    };
    let mut output = Vec::new();
    {
        let mut logger = EventLogger::stdout(&mut output);
        publish_packet_in_mode(&mut logger, &result, CaptureMode::Inline);
        publish_inline_verdict(&mut logger, Some(&result), &receipt, 7);
        publish_inline_verdict(
            &mut logger,
            None,
            &InlineReceipt {
                id: 6,
                delivery_number: 3,
                sent: false,
                reason: VerdictReason::MissingPayload,
                fallback: true,
                ..receipt
            },
            7,
        );
        assert!(logger.finish());
    }
    let rows: Vec<Value> = output
        .split(|&byte| byte == b'\n')
        .filter(|row| !row.is_empty())
        .map(|row| serde_json::from_slice(row).unwrap())
        .collect();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0]["event_type"], "engine_error");
    assert_eq!(rows[0]["mode"], "inline");
    assert_eq!(rows[0]["enforced"], false);
    let sent = &rows[1];
    assert_eq!(sent["event_type"], "verdict");
    assert_eq!(sent["enforced"], true);
    assert_eq!(sent["timestamp_us"], 42);
    assert_eq!(sent["timestamp_status"], "receive");
    assert_eq!(sent["queue_num"], 7);
    assert_eq!(sent["queue_packet_id"], 5);
    assert_eq!(sent["queue_delivery_number"], 2);
    assert_eq!(sent["inspection_status"], "limited");
    assert_eq!(sent["reason"], "rules");
    assert_eq!(sent["sid"], 7);
    let failed = &rows[2];
    assert_eq!(failed["event_type"], "verdict");
    assert_eq!(failed["enforced"], false);
    assert_eq!(failed["verdict_sent"], false);
    assert_eq!(failed["fallback"], true);
    assert_eq!(failed["inspection_status"], "error");
    assert_eq!(failed["reason"], "verdict_send_failed");
    assert!(failed["sid"].is_null());
    assert!(failed["rules_enabled"].is_null());
}

#[test]
fn inline_stats_separate_rule_decisions_and_queue_outcomes() {
    let mut finish = empty_finish(EngineEnd::Aborted);
    finish.stats.rules.drops = 2;
    let queue = QueueStats {
        callbacks: 6,
        valid_ids: 5,
        attempts: 5,
        accepted: 1,
        dropped: 3,
        failed: 1,
        fallback_drops: 1,
        missing_ids: 1,
        processing_errors: 1,
        receive_errors: 2,
        overflow_errors: 1,
        close_errors: 1,
    };
    let mut output = Vec::new();
    {
        let mut logger = EventLogger::stdout(&mut output);
        publish_queue_close_error(&mut logger, Some(42));
        publish_inline_finish(
            &mut logger,
            &finish,
            &InlinePublication {
                queue_num: 7,
                queue: Some(&queue),
                run_complete: false,
                stop_reason: "error",
            },
        );
        assert!(logger.finish());
    }
    let rows: Vec<Value> = output
        .split(|&byte| byte == b'\n')
        .filter(|row| !row.is_empty())
        .map(|row| serde_json::from_slice(row).unwrap())
        .collect();
    assert_eq!(rows.len(), 2);
    assert!(
        rows.iter()
            .all(|row| row["mode"] == "inline" && row["enforced"] == false)
    );
    assert_eq!(rows[0]["error_domain"], "nfqueue");
    assert_eq!(rows[0]["reason"], "close_failed");
    assert_eq!(rows[0]["timestamp_status"], "receive");
    let stats = &rows[1];
    assert_eq!(stats["queue_num"], 7);
    assert_eq!(stats["run_complete"], false);
    assert_eq!(stats["stop_reason"], "error");
    assert_eq!(stats["simulated_drop_packets"], 0);
    assert_eq!(stats["logical_rule_drop_packets"], 2);
    assert_eq!(stats["actual_drop_packets"], 3);
    assert_eq!(stats["actual_accept_packets"], 1);
    assert_eq!(stats["fallback_drop_packets"], 1);
    assert_eq!(
        stats["queue_stats"],
        serde_json::json!({
            "callbacks": 6, "valid_ids": 5, "attempts": 5, "accepted": 1, "dropped": 3,
            "failed": 1, "missing_ids": 1, "processing_errors": 1, "receive_errors": 2,
            "overflow_errors": 1, "close_errors": 1,
        })
    );
}
