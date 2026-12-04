use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::ops::RangeInclusive;
use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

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

pub fn parse(arguments: Vec<OsString>) -> Result<Command, UsageError> {
    match arguments.as_slice() {
        [argument] if argument == "--help" => Ok(Command::Help),
        [argument] if argument == "--version" => Ok(Command::Version),
        _ => parse_capture(&arguments).map(Command::Capture),
    }
}

fn parse_capture(arguments: &[OsString]) -> Result<Config, UsageError> {
    let mut options = arguments.iter();
    let mut seen = HashSet::new();
    let (mut mode, mut input, mut interface, mut rules, mut log) = (None, None, None, None, None);
    let (mut packet_limit, mut queue_number, mut rule_state_bytes) = (None, None, None);
    let mut enable_inline = false;
    let mut max_flows = DEFAULT_MAX_FLOWS;
    let mut idle_timeout_seconds = DEFAULT_IDLE_TIMEOUT_SECONDS;
    let mut tcp_stream_bytes = DEFAULT_TCP_STREAM_BYTES;
    let mut tcp_memory_bytes = DEFAULT_TCP_MEMORY_BYTES;

    while let Some(option) = options.next() {
        let option = option.to_str().ok_or(UsageError)?;
        if !seen.insert(option) {
            return Err(UsageError);
        }
        if option == "--enable-inline" {
            enable_inline = true;
            continue;
        }
        let value = options
            .next()
            .filter(|value| !value.is_empty() && !value.as_encoded_bytes().starts_with(b"--"))
            .ok_or(UsageError)?;
        match option {
            "--mode" => mode = value.to_str(),
            "--input" => input = Some(PathBuf::from(value)),
            "--interface" => interface = Some(value.clone()),
            "--rules" => rules = Some(PathBuf::from(value)),
            "--log" if value == "-" => log = Some(LogDestination::Stdout),
            "--log" => log = Some(LogDestination::File(PathBuf::from(value))),
            "--packet-count" => packet_limit = Some(decimal(value, 1..=u64::MAX)?),
            "--queue-num" => queue_number = Some(decimal(value, 0..=u16::MAX)?),
            "--max-flows" => max_flows = decimal(value, 1..=usize::MAX)?,
            "--flow-idle-timeout-seconds" => {
                idle_timeout_seconds = decimal(value, 1..=MAX_IDLE_TIMEOUT_SECONDS)?;
            }
            "--tcp-stream-bytes" => tcp_stream_bytes = decimal(value, 1..=0x7fff_ffff)?,
            "--tcp-memory-bytes" => tcp_memory_bytes = decimal(value, 1..=usize::MAX)?,
            "--rule-state-bytes" => rule_state_bytes = Some(decimal(value, 1..=usize::MAX)?),
            _ => return Err(UsageError),
        }
    }

    if rule_state_bytes.is_some() && rules.is_none() {
        return Err(UsageError);
    }

    let capture = match (mode, input, interface, queue_number, enable_inline) {
        (Some("pcap"), Some(input), None, None, false) if packet_limit.is_none() => {
            Capture::Pcap(input)
        }
        (Some("live"), None, Some(interface), None, false) => Capture::Live {
            interface,
            packet_limit,
        },
        (Some("inline"), None, None, Some(queue_number), true) => Capture::Inline {
            queue_number,
            packet_limit,
        },
        _ => return Err(UsageError),
    };

    Ok(Config {
        capture,
        rules,
        log,
        max_flows,
        flow_idle_timeout: Duration::from_secs(idle_timeout_seconds),
        tcp_stream_bytes,
        tcp_memory_bytes,
        rule_state_bytes: rule_state_bytes.unwrap_or(DEFAULT_RULE_STATE_BYTES),
    })
}

fn decimal<T>(value: &OsStr, range: RangeInclusive<T>) -> Result<T, UsageError>
where
    T: FromStr + PartialOrd,
{
    let text = value.to_str().ok_or(UsageError)?;
    if !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(UsageError);
    }
    let number = text.parse().map_err(|_| UsageError)?;
    range.contains(&number).then_some(number).ok_or(UsageError)
}
