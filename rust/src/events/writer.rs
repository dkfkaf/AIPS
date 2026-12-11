//! JSONL destinations, write accounting, and output failure handling.

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::IntoRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use super::{Event, line_for};

const MAX_LINE_BYTES: usize = 65_536;

#[derive(Debug, thiserror::Error)]
#[error("Cannot create new JSONL file; it may exist or its parent is unavailable.")]
pub struct LogOpenError;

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

    pub(super) fn emit<'event>(&mut self, make: impl FnOnce() -> Event<'event>) {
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
