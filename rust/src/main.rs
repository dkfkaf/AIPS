use std::io::{self, Write};
use std::process::ExitCode;

use miniips::cli::{Capture, Command, HELP_TEXT, USAGE_ERROR, parse};
use miniips::events::{LogOpenError, ignore_file_size_signal};
use miniips::live::RunSignals;
use miniips::rules::RuleLoadError;

mod capture_run;

fn main() -> ExitCode {
    let arguments = std::env::args_os().skip(1).collect();
    let output = match parse(arguments) {
        Ok(Command::Help) => io::stdout().lock().write_all(HELP_TEXT.as_bytes()),
        Ok(Command::Version) => {
            writeln!(io::stdout().lock(), "miniips {}", env!("CARGO_PKG_VERSION"))
        }
        Ok(Command::Capture(config)) => {
            let mut errors = io::stderr().lock();
            if !matches!(config.capture, Capture::Inline { .. })
                && config.log.is_some()
                && ignore_file_size_signal().is_err()
            {
                let _ = writeln!(errors, "log_error: Cannot handle log output signals.");
                return ExitCode::FAILURE;
            }
            let result = (|| {
                let signals = matches!(config.capture, Capture::Live { .. })
                    .then(RunSignals::install)
                    .transpose()?;
                capture_run::run(
                    &config,
                    signals.as_ref(),
                    &mut io::stdout().lock(),
                    &mut errors,
                )
            })();
            return match result {
                Ok(true) => ExitCode::SUCCESS,
                Ok(false) => ExitCode::FAILURE,
                Err(error) if error.is::<io::Error>() => {
                    let _ = writeln!(errors, "capture_error: Output stream failed.");
                    ExitCode::FAILURE
                }
                Err(error) => {
                    let domain = if error.is::<RuleLoadError>() {
                        "rule_error"
                    } else if error.is::<LogOpenError>() {
                        "log_error"
                    } else {
                        "capture_error"
                    };
                    let _ = writeln!(errors, "{domain}: {error}");
                    ExitCode::FAILURE
                }
            };
        }
        Err(_) => {
            let _ = write!(io::stderr().lock(), "{USAGE_ERROR}{HELP_TEXT}");
            return ExitCode::from(2);
        }
    };
    output.map_or(ExitCode::FAILURE, |()| ExitCode::SUCCESS)
}
