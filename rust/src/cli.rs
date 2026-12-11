use std::ffi::OsString;
use std::ops::RangeInclusive;
use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

use clap::builder::{OsStringValueParser, TypedValueParser};
use clap::{Parser, ValueEnum};

pub const HELP_TEXT: &str = concat!(
    "Usage: miniips --help | --version\n",
    "       miniips --mode pcap --input <file.pcap>\n",
    "       miniips --mode live --interface <name>\n",
    "       miniips --mode inline --queue-num N --enable-inline\n",
    "\n",
    "Options:\n",
    "  --help       Show this help message.\n",
    "  --version    Show the program version.\n",
    "  --mode pcap  Analyze an offline Ethernet IPv4 TCP/UDP capture.\n",
    "  --mode live  Inspect an Ethernet interface without blocking traffic.\n",
    "  --interface NAME Select the live capture interface.\n",
    "  --packet-count N Stop live capture after N frames (optional).\n",
    "  --queue-num N Bind IPv4 NFQUEUE 0..65535 (inline only).\n",
    "  --enable-inline Explicitly enable real NFQUEUE verdicts.\n",
    "  --input PATH Read packets from this capture file.\n",
    "  --max-flows N Limit active flows (default: 10000).\n",
    "  --flow-idle-timeout-seconds N Expire idle flows (default: 120).\n",
    "  --tcp-stream-bytes N Limit each TCP prefix/depth (default: 65536).\n",
    "  --tcp-memory-bytes N Limit TCP payload arrays + bitmaps (default: 134217728).\n",
    "  --rules PATH Load and apply validated JSON rules (optional).\n",
    "  --log PATH  Create a new JSONL file; '-' selects JSONL-only stdout.\n",
    "  --rule-state-bytes N Limit stream-rule watermark arrays (default: 33554432).\n",
    "\n",
    "A7: PCAP/live are simulated; inline sends real verdicts without editing firewall rules.\n",
    "Memory limit covers arrays, not total process RSS. Incomplete streams are reported.\n",
);
pub const USAGE_ERROR: &str = "Expected --help, --version, or --mode pcap --input PATH.\n";

const MAX_IDLE_TIMEOUT_SECONDS: u64 = i64::MAX as u64 / 1_000_000;
const DEFAULT_MAX_FLOWS: usize = 10_000;
const DEFAULT_IDLE_TIMEOUT_SECONDS: u64 = 120;
const DEFAULT_TCP_STREAM_BYTES: usize = 65_536;
const DEFAULT_TCP_MEMORY_BYTES: usize = 134_217_728;
const DEFAULT_RULE_STATE_BYTES: usize = 33_554_432;

#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    Help,
    Version,
    Capture(Config),
}

#[derive(Debug, PartialEq, Eq)]
pub enum Capture {
    Pcap(PathBuf),
    Live {
        interface: OsString,
        packet_limit: Option<u64>,
    },
    Inline {
        queue_number: u16,
        packet_limit: Option<u64>,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub enum LogDestination {
    Stdout,
    File(PathBuf),
}

#[derive(Debug, PartialEq, Eq)]
pub struct Config {
    pub capture: Capture,
    pub rules: Option<PathBuf>,
    pub log: Option<LogDestination>,
    pub max_flows: usize,
    pub flow_idle_timeout: Duration,
    pub tcp_stream_bytes: usize,
    pub tcp_memory_bytes: usize,
    pub rule_state_bytes: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub struct UsageError;

#[derive(Clone, Copy, ValueEnum)]
enum Mode {
    Pcap,
    Live,
    Inline,
}

#[derive(Parser)]
#[command(
    name = "miniips",
    no_binary_name = true,
    disable_help_flag = true,
    disable_version_flag = true
)]
struct Options {
    #[arg(long, value_enum)]
    mode: Mode,
    #[arg(long, allow_hyphen_values = true, value_parser = path_value())]
    input: Option<PathBuf>,
    #[arg(long, allow_hyphen_values = true, value_parser = os_value())]
    interface: Option<OsString>,
    #[arg(long, allow_hyphen_values = true, value_parser = path_value())]
    rules: Option<PathBuf>,
    #[arg(long, allow_hyphen_values = true, value_parser = path_value())]
    log: Option<PathBuf>,
    #[arg(long)]
    enable_inline: bool,
    #[arg(long, value_parser = |value: &str| decimal(value, 1..=u64::MAX))]
    packet_count: Option<u64>,
    #[arg(long, value_parser = |value: &str| decimal(value, 0..=u16::MAX))]
    queue_num: Option<u16>,
    #[arg(long, default_value_t = DEFAULT_MAX_FLOWS, value_parser = positive_usize)]
    max_flows: usize,
    #[arg(long, default_value_t = DEFAULT_IDLE_TIMEOUT_SECONDS, value_parser = |value: &str| decimal(value, 1..=MAX_IDLE_TIMEOUT_SECONDS))]
    flow_idle_timeout_seconds: u64,
    #[arg(long, default_value_t = DEFAULT_TCP_STREAM_BYTES, value_parser = |value: &str| decimal(value, 1..=0x7fff_ffff_usize))]
    tcp_stream_bytes: usize,
    #[arg(long, default_value_t = DEFAULT_TCP_MEMORY_BYTES, value_parser = positive_usize)]
    tcp_memory_bytes: usize,
    #[arg(long, requires = "rules", value_parser = positive_usize)]
    rule_state_bytes: Option<usize>,
}

pub fn parse(arguments: Vec<OsString>) -> Result<Command, UsageError> {
    match arguments.as_slice() {
        [argument] if argument == "--help" => Ok(Command::Help),
        [argument] if argument == "--version" => Ok(Command::Version),
        _ => parse_capture(arguments).map(Command::Capture),
    }
}

fn parse_capture(arguments: Vec<OsString>) -> Result<Config, UsageError> {
    // The CLI contract requires a separate value and has no option terminator.
    if arguments.iter().any(|argument| {
        let bytes = argument.as_encoded_bytes();
        bytes == b"--" || (bytes.starts_with(b"--") && bytes.contains(&b'='))
    }) {
        return Err(UsageError);
    }
    let options = Options::try_parse_from(arguments).map_err(|_| UsageError)?;

    let capture = match (
        options.mode,
        options.input,
        options.interface,
        options.queue_num,
        options.enable_inline,
    ) {
        (Mode::Pcap, Some(input), None, None, false) if options.packet_count.is_none() => {
            Capture::Pcap(input)
        }
        (Mode::Live, None, Some(interface), None, false) => Capture::Live {
            interface,
            packet_limit: options.packet_count,
        },
        (Mode::Inline, None, None, Some(queue_number), true) => Capture::Inline {
            queue_number,
            packet_limit: options.packet_count,
        },
        _ => return Err(UsageError),
    };

    Ok(Config {
        capture,
        rules: options.rules,
        log: options.log.map(|path| {
            if path.as_os_str() == "-" {
                LogDestination::Stdout
            } else {
                LogDestination::File(path)
            }
        }),
        max_flows: options.max_flows,
        flow_idle_timeout: Duration::from_secs(options.flow_idle_timeout_seconds),
        tcp_stream_bytes: options.tcp_stream_bytes,
        tcp_memory_bytes: options.tcp_memory_bytes,
        rule_state_bytes: options.rule_state_bytes.unwrap_or(DEFAULT_RULE_STATE_BYTES),
    })
}

fn os_value() -> impl TypedValueParser<Value = OsString> {
    OsStringValueParser::new().try_map(|value| {
        if value.is_empty() || value.as_encoded_bytes().starts_with(b"--") {
            return Err("Expected a nonempty value.");
        }
        Ok(value)
    })
}

fn path_value() -> impl TypedValueParser<Value = PathBuf> {
    os_value().map(PathBuf::from)
}

fn positive_usize(value: &str) -> Result<usize, &'static str> {
    decimal(value, 1..=usize::MAX)
}

fn decimal<T>(text: &str, range: RangeInclusive<T>) -> Result<T, &'static str>
where
    T: FromStr + PartialOrd,
{
    let error = "Expected a decimal integer in range.";
    if !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(error);
    }
    let number = text.parse().map_err(|_| error)?;
    range.contains(&number).then_some(number).ok_or(error)
}
