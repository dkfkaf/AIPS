use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::sync::atomic::{AtomicUsize, Ordering};

use miniips::events::{EventLogger, publish_capture_error};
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
