//! Validated JSON rules and bounded per-flow stream matching.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet, hash_map::Entry};
use std::fmt;
use std::fs::File;
use std::io::Read;
use std::path::Path;

use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};

use crate::flow::{FlowDirection, FlowEndpoint, FlowKey, FlowObservation, make_flow_key};
use crate::packet::{ParsedPacket, TransportProtocol};
use crate::reassembly::{ByteRange, ReassemblyIssue, ReassemblyUpdate};

const MAX_FILE_BYTES: usize = 1_048_576;
const MAX_RULES: usize = 1024;
const MAX_JSON_DEPTH: usize = 8;
const INVALID_JSON: &str = "Invalid JSON syntax, type, encoding or numeric range.";
const INVALID_ROOT: &str = "Expected one rules array with at most 1024 entries.";
const EXCESSIVE_DEPTH: &str = "JSON nesting exceeds depth 8.";
const DUPLICATE_KEY: &str = "Duplicate JSON object key.";
const REQUIRED_FIELDS: [&str; 8] = [
    "sid", "enabled", "priority", "action", "protocol", "scope", "content", "message",
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuleAction {
    Alert,
    Drop,
    Pass,
}

impl RuleAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Alert => "alert",
            Self::Drop => "drop",
            Self::Pass => "pass",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuleScope {
    Packet,
    Stream,
}

impl RuleScope {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Packet => "packet",
            Self::Stream => "stream",
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum RuleProtocol {
    Tcp,
    Udp,
    Any,
}

#[derive(Debug)]
struct Rule {
    sid: u32,
    enabled: bool,
    priority: i32,
    action: RuleAction,
    scope: RuleScope,
    protocol: RuleProtocol,
    src_port: Option<u16>,
    dst_port: Option<u16>,
    content: String,
    message: String,
    failure: Vec<usize>,
    stream_index: Option<usize>,
}

#[derive(Debug)]
pub struct RuleLoadError(String);

impl fmt::Display for RuleLoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for RuleLoadError {}

impl From<&str> for RuleLoadError {
    fn from(message: &str) -> Self {
        Self(message.to_owned())
    }
}

#[derive(Debug, Default)]
pub struct RuleSet {
    rules: Vec<Rule>,
    stream_rule_count: usize,
}

impl RuleSet {
    pub fn load_file(path: &Path) -> Result<Self, RuleLoadError> {
        let mut file = File::open(path)
            .map_err(|_| RuleLoadError::from("Cannot open rule file."))?
            .take(MAX_FILE_BYTES as u64 + 1);
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)
            .map_err(|_| RuleLoadError::from("Cannot read rule file."))?;
        Self::parse(&bytes)
    }

    pub fn parse(source: &[u8]) -> Result<Self, RuleLoadError> {
        if source.len() > MAX_FILE_BYTES {
            return Err("Rule file exceeds 1 MiB.".into());
        }
        if source.contains(&0) {
            return Err("Unexpected NUL in JSON source.".into());
        }
        let root = parse_json(source.strip_prefix(b"\xef\xbb\xbf").unwrap_or(source))?;
        let Value::Object(mut root) = root else {
            return Err(INVALID_ROOT.into());
        };
        let Some(Value::Array(items)) = root.remove("rules") else {
            return Err(INVALID_ROOT.into());
        };
        if !root.is_empty() || items.len() > MAX_RULES {
            return Err(INVALID_ROOT.into());
        }
        let mut rules = Vec::with_capacity(items.len());
        let mut sids = HashSet::with_capacity(items.len());
        for (index, item) in items.iter().enumerate() {
            let rule = parse_rule(item)
                .map_err(|error| RuleLoadError(format!("Rule index {index}: {error}")))?;
            if !sids.insert(rule.sid) {
                return Err(RuleLoadError(format!("Rule index {index}: Duplicate sid.")));
            }
            rules.push(rule);
        }
        rules.sort_unstable_by_key(|rule| (rule.priority, rule.sid));
        let mut stream_rule_count = 0;
        for rule in &mut rules {
            if rule.enabled && rule.scope == RuleScope::Stream {
                rule.stream_index = Some(stream_rule_count);
                stream_rule_count += 1;
            }
        }
        Ok(Self {
            rules,
            stream_rule_count,
        })
    }
}

fn parse_rule(item: &Value) -> Result<Rule, RuleLoadError> {
    let fields = item.as_object().ok_or("Rule must be an object.")?;
    for name in REQUIRED_FIELDS {
        if !fields.contains_key(name) {
            return Err(RuleLoadError(format!("Missing field: {name}")));
        }
    }
    if fields.keys().any(|key| {
        !REQUIRED_FIELDS.contains(&key.as_str()) && !matches!(key.as_str(), "src_port" | "dst_port")
    }) {
        return Err("Unknown rule field.".into());
    }

    let sid = integer(&fields["sid"], 1, i64::from(u32::MAX), "sid")? as u32;
    let priority = integer(
        &fields["priority"],
        i64::from(i32::MIN),
        i64::from(i32::MAX),
        "priority",
    )? as i32;
    let enabled = fields["enabled"]
        .as_bool()
        .ok_or("enabled must be boolean.")?;
    let action = match string_field(fields, "action", 5)? {
        "alert" => RuleAction::Alert,
        "drop" => RuleAction::Drop,
        "pass" => RuleAction::Pass,
        _ => return Err("Unsupported action.".into()),
    };
    let protocol = match string_field(fields, "protocol", 3)? {
        "tcp" => RuleProtocol::Tcp,
        "udp" => RuleProtocol::Udp,
        "any" => RuleProtocol::Any,
        _ => return Err("Unsupported protocol.".into()),
    };
    let scope = match string_field(fields, "scope", 6)? {
        "packet" => RuleScope::Packet,
        "stream" if matches!(protocol, RuleProtocol::Tcp) => RuleScope::Stream,
        _ => return Err("scope must be packet, or stream with tcp only.".into()),
    };
    let src_port = port(fields, "src_port")?;
    let dst_port = port(fields, "dst_port")?;
    let content = string_field(fields, "content", 4096)?.to_owned();
    if !content.bytes().all(|byte| (0x20..=0x7e).contains(&byte)) {
        return Err("content must contain printable ASCII only.".into());
    }
    let message = string_field(fields, "message", 1024)?.to_owned();
    let failure = failure_table(content.as_bytes());
    Ok(Rule {
        sid,
        enabled,
        priority,
        action,
        protocol,
        scope,
        src_port,
        dst_port,
        content,
        message,
        failure,
        stream_index: None,
    })
}

fn integer(value: &Value, min: i64, max: i64, field: &str) -> Result<i64, RuleLoadError> {
    value
        .as_i64()
        .filter(|number| (min..=max).contains(number))
        .ok_or_else(|| RuleLoadError(format!("{field} must be an integer in range.")))
}

fn port(fields: &Map<String, Value>, key: &str) -> Result<Option<u16>, RuleLoadError> {
    fields
        .get(key)
        .map(|value| integer(value, 0, i64::from(u16::MAX), key).map(|number| number as u16))
        .transpose()
}

fn string_field<'a>(
    fields: &'a Map<String, Value>,
    key: &str,
    max_bytes: usize,
) -> Result<&'a str, RuleLoadError> {
    let text = fields[key]
        .as_str()
        .ok_or_else(|| RuleLoadError(format!("{key} must be a string.")))?;
    if text.is_empty() || text.len() > max_bytes {
        return Err(RuleLoadError(format!("{key} length is outside its limit.")));
    }
    Ok(text)
}

// serde_json's Value deserializer accepts duplicate keys. Validate the input
// during deserialization so neither duplicate values nor deep objects are retained.
fn parse_json(source: &[u8]) -> Result<Value, RuleLoadError> {
    let source = normalize_signed_zero(source);
    let mut reader = serde_json::Deserializer::from_slice(&source);
    JsonSeed(0)
        .deserialize(&mut reader)
        .and_then(|value| {
            reader.end()?;
            Ok(value)
        })
        .map_err(|error| {
            let detail = error.to_string();
            if detail.starts_with(EXCESSIVE_DEPTH) {
                EXCESSIVE_DEPTH.into()
            } else if detail.starts_with(DUPLICATE_KEY) {
                DUPLICATE_KEY.into()
            } else {
                INVALID_JSON.into()
            }
        })
}

// The C++ loader treats JSON -0 as an integer, while serde_json keeps its float sign.
// Replace only standalone -0 tokens outside strings and preserve source offsets.
fn normalize_signed_zero(source: &[u8]) -> Cow<'_, [u8]> {
    let mut input = source.iter().enumerate();
    let mut quoted = false;
    let mut normalized = None;
    while let Some((index, &byte)) = input.next() {
        match byte {
            b'"' => quoted = !quoted,
            b'\\' if quoted => {
                input.next();
            }
            b'-' if !quoted
                && (index == 0
                    || matches!(
                        source[index - 1],
                        b' ' | b'\t' | b'\n' | b'\r' | b':' | b',' | b'['
                    ))
                && source.get(index + 1) == Some(&b'0')
                && source.get(index + 2).is_none_or(|&next| {
                    matches!(next, b' ' | b'\t' | b'\n' | b'\r' | b',' | b']' | b'}')
                }) =>
            {
                normalized.get_or_insert_with(|| source.to_vec())[index] = b' ';
            }
            _ => {}
        }
    }
    normalized.map_or(Cow::Borrowed(source), Cow::Owned)
}

#[derive(Clone, Copy)]
struct JsonSeed(usize);

impl JsonSeed {
    fn check_depth<E: de::Error>(self) -> Result<(), E> {
        if self.0 > MAX_JSON_DEPTH {
            return Err(E::custom(EXCESSIVE_DEPTH));
        }
        Ok(())
    }

    fn scalar<E: de::Error>(self, value: impl Into<Value>) -> Result<Value, E> {
        self.check_depth()?;
        Ok(value.into())
    }
}

impl<'de> DeserializeSeed<'de> for JsonSeed {
    type Value = Value;

    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for JsonSeed {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        self.scalar(Value::Null)
    }

    fn visit_bool<E: de::Error>(self, value: bool) -> Result<Value, E> {
        self.scalar(value)
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<Value, E> {
        self.scalar(value)
    }

    fn visit_string<E: de::Error>(self, value: String) -> Result<Value, E> {
        self.scalar(value)
    }

    fn visit_i64<E: de::Error>(self, value: i64) -> Result<Value, E> {
        self.scalar(value)
    }

    fn visit_u64<E: de::Error>(self, value: u64) -> Result<Value, E> {
        self.scalar(value)
    }

    fn visit_f64<E: de::Error>(self, value: f64) -> Result<Value, E> {
        self.scalar(Number::from_f64(value).ok_or_else(|| E::custom(INVALID_JSON))?)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut sequence: A) -> Result<Value, A::Error> {
        self.check_depth()?;
        let mut items = Vec::new();
        while let Some(item) = sequence.next_element_seed(Self(self.0 + 1))? {
            items.push(item);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut object: A) -> Result<Value, A::Error> {
        self.check_depth()?;
        let mut fields = Map::new();
        while let Some(key) = object.next_key::<String>()? {
            if self.0 == MAX_JSON_DEPTH {
                return Err(de::Error::custom(EXCESSIVE_DEPTH));
            }
            if fields.contains_key(&key) {
                return Err(de::Error::custom(DUPLICATE_KEY));
            }
            fields.insert(key, object.next_value_seed(Self(self.0 + 1))?);
        }
        Ok(Value::Object(fields))
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum DetectionAction {
    #[default]
    Allow,
    Drop,
}

impl DetectionAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Drop => "drop",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RuleMatch {
    pub sid: u32,
    pub action: RuleAction,
    pub scope: RuleScope,
    pub end_offset: usize,
    pub message: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DetectionDecision {
    pub action: DetectionAction,
    pub terminal_sid: Option<u32>,
    pub matches: Vec<RuleMatch>,
    pub suppressed: usize,
    /// An eligible stream range was checked. This does not describe coverage of the full stream.
    pub stream_evaluated: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DetectionError {
    InvalidConfiguration,
    InvalidPacket,
    InconsistentPayloadLength,
    InconsistentFlow,
    InconsistentReassembly,
    InvalidPrefixRange,
    InconsistentPayloadRange,
    ChangedEndpoints,
    FlowStateLimit,
    MemoryStateLimit,
    AllocationFailed,
}

impl DetectionError {
    pub const fn is_state_limit(self) -> bool {
        matches!(self, Self::FlowStateLimit | Self::MemoryStateLimit)
    }
}

impl fmt::Display for DetectionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidConfiguration => "Rule state capacity and memory must be positive.",
            Self::InvalidPacket => "Invalid parsed packet for rule inspection.",
            Self::InconsistentPayloadLength => "Inconsistent payload length for rule inspection.",
            Self::InconsistentFlow => "Inconsistent flow context for rules.",
            Self::InconsistentReassembly => "Inconsistent reassembly context for rules.",
            Self::InvalidPrefixRange => "Invalid related prefix range for rules.",
            Self::InconsistentPayloadRange => {
                "Reassembly ranges cannot be produced by this payload."
            }
            Self::ChangedEndpoints => "Rule flow ID cannot change endpoints.",
            Self::FlowStateLimit => "Stream rule flow capacity or retired ID violation.",
            Self::MemoryStateLimit => "Stream rule watermark memory limit exceeded.",
            Self::AllocationFailed => "Unable to allocate stream rule watermarks.",
        })
    }
}

impl std::error::Error for DetectionError {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RuleEngineConfig {
    pub max_flows: usize,
    pub state_bytes: usize,
}

impl Default for RuleEngineConfig {
    fn default() -> Self {
        Self {
            max_flows: 10_000,
            state_bytes: 33_554_432,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RuleEngineStats {
    pub packets_evaluated: u64,
    pub events_emitted: u64,
    pub suppressed: u64,
    pub drops: u64,
    pub active_flows: usize,
    pub state_bytes: usize,
    pub peak_state_bytes: usize,
}

struct FlowState {
    key: FlowKey,
    first_source: FlowEndpoint,
    ends: [Vec<u64>; 2],
}

pub struct RuleEngine {
    rules: RuleSet,
    config: RuleEngineConfig,
    flows: HashMap<u64, FlowState>,
    highest_id: u64,
    stats: RuleEngineStats,
}

impl RuleEngine {
    pub fn new(rules: RuleSet, config: RuleEngineConfig) -> Result<Self, DetectionError> {
        if config.max_flows == 0 || config.state_bytes == 0 {
            return Err(DetectionError::InvalidConfiguration);
        }
        Ok(Self {
            rules,
            config,
            flows: HashMap::new(),
            highest_id: 0,
            stats: RuleEngineStats::default(),
        })
    }

    pub fn evaluate(
        &mut self,
        packet: &ParsedPacket<'_>,
        flow: Option<&FlowObservation>,
        stream: Option<&ReassemblyUpdate<'_>>,
    ) -> Result<DetectionDecision, DetectionError> {
        validate_input(packet, flow, stream)?;
        let count = self.rules.stream_rule_count;
        let mut entry = if let Some(flow) = flow
            && packet.protocol == TransportProtocol::Tcp
            && count != 0
        {
            let id = flow.flow.flow_id;
            let full = self.flows.len() >= self.config.max_flows;
            Some(match self.flows.entry(id) {
                Entry::Occupied(entry) => {
                    let state = entry.into_mut();
                    if state.key != flow.flow.key || state.first_source != flow.flow.first_source {
                        return Err(DetectionError::ChangedEndpoints);
                    }
                    state
                }
                Entry::Vacant(entry) => {
                    if id <= self.highest_id || full {
                        return Err(DetectionError::FlowStateLimit);
                    }
                    self.highest_id = id;
                    entry.insert(FlowState {
                        key: flow.flow.key,
                        first_source: flow.flow.first_source,
                        ends: [Vec::new(), Vec::new()],
                    })
                }
            })
        } else {
            None
        };

        let ranges = stream.map_or([None, None], related_ranges);
        let mut decision = DetectionDecision {
            stream_evaluated: count != 0 && ranges.iter().any(Option::is_some),
            ..DetectionDecision::default()
        };
        for rule in &self.rules.rules {
            if !rule.enabled || !rule.matches_header(packet) {
                continue;
            }
            let end = match rule.scope {
                RuleScope::Packet => last_match(
                    rule,
                    packet.payload,
                    ByteRange {
                        begin: 0,
                        end: packet.payload.len(),
                    },
                ),
                RuleScope::Stream => stream.map_or(0, |stream| {
                    ranges
                        .into_iter()
                        .flatten()
                        .map(|range| last_match(rule, stream.contiguous_prefix, range))
                        .max()
                        .unwrap_or(0)
                }),
            };
            if end == 0 {
                continue;
            }
            let mut emit = true;
            if let Some(index) = rule.stream_index {
                let (Some(state), Some(flow)) = (entry.as_deref_mut(), flow) else {
                    return Err(DetectionError::InconsistentReassembly);
                };
                let direction = usize::from(flow.direction == FlowDirection::Backward);
                let watermarks = &mut state.ends[direction];
                allocate_watermarks(watermarks, count, self.config.state_bytes, &mut self.stats)?;
                let previous = &mut watermarks[index];
                emit = end as u64 > *previous;
                if emit {
                    *previous = end as u64;
                }
            }
            if emit {
                decision.matches.push(RuleMatch {
                    sid: rule.sid,
                    action: rule.action,
                    scope: rule.scope,
                    end_offset: end,
                    message: rule.message.clone(),
                });
            } else {
                decision.suppressed += 1;
            }
            // A retransmission can suppress a duplicate event and still receive a terminal verdict.
            if rule.action != RuleAction::Alert {
                decision.terminal_sid = Some(rule.sid);
                if rule.action == RuleAction::Drop {
                    decision.action = DetectionAction::Drop;
                }
                break;
            }
        }
        self.stats.packets_evaluated += 1;
        self.stats.events_emitted += decision.matches.len() as u64;
        self.stats.suppressed += decision.suppressed as u64;
        self.stats.drops += u64::from(decision.action == DetectionAction::Drop);
        Ok(decision)
    }

    pub fn forget_flow(&mut self, id: u64) {
        if let Some(entry) = self.flows.remove(&id) {
            self.stats.state_bytes -=
                entry.ends.iter().map(Vec::len).sum::<usize>() * size_of::<u64>();
        }
    }

    /// Releases stream rule memory while retaining ID history and statistics.
    pub fn clear(&mut self) {
        self.flows.clear();
        self.stats.state_bytes = 0;
    }

    pub fn stats(&self) -> RuleEngineStats {
        RuleEngineStats {
            active_flows: self.flows.len(),
            ..self.stats
        }
    }
}

fn allocate_watermarks(
    array: &mut Vec<u64>,
    count: usize,
    budget: usize,
    stats: &mut RuleEngineStats,
) -> Result<(), DetectionError> {
    if !array.is_empty() {
        return Ok(());
    }
    let cost = count * size_of::<u64>();
    if cost > budget - stats.state_bytes {
        return Err(DetectionError::MemoryStateLimit);
    }
    array
        .try_reserve_exact(count)
        .map_err(|_| DetectionError::AllocationFailed)?;
    array.resize(count, 0);
    stats.state_bytes += cost;
    stats.peak_state_bytes = stats.peak_state_bytes.max(stats.state_bytes);
    Ok(())
}

fn validate_input(
    packet: &ParsedPacket<'_>,
    flow: Option<&FlowObservation>,
    stream: Option<&ReassemblyUpdate<'_>>,
) -> Result<(), DetectionError> {
    let tcp = packet.protocol == TransportProtocol::Tcp;
    let transport_size_valid = if tcp {
        (20..=60).contains(&packet.transport_header_bytes)
            && packet.transport_header_bytes.is_multiple_of(4)
    } else {
        packet.transport_header_bytes == 8
    };
    if packet.captured_at_us < 0
        || tcp != packet.tcp.is_some()
        || !(20..=60).contains(&packet.ip_header_bytes)
        || !packet.ip_header_bytes.is_multiple_of(4)
        || !transport_size_valid
    {
        return Err(DetectionError::InvalidPacket);
    }
    let headers = packet.ip_header_bytes + packet.transport_header_bytes;
    let total = usize::from(packet.ip_total_length);
    if total.checked_sub(headers) != Some(packet.payload.len()) {
        return Err(DetectionError::InconsistentPayloadLength);
    }
    if let Some(flow) = flow {
        let source = FlowEndpoint {
            ip: packet.src_ip,
            port: packet.src_port,
        };
        let direction = if source == flow.flow.first_source {
            FlowDirection::Forward
        } else {
            FlowDirection::Backward
        };
        if flow.flow.flow_id == 0
            || flow.flow.key != make_flow_key(packet)
            || ![flow.flow.key.low, flow.flow.key.high].contains(&flow.flow.first_source)
            || flow.direction != direction
        {
            return Err(DetectionError::InconsistentFlow);
        }
    }
    if let Some(stream) = stream {
        let prefix = stream.contiguous_prefix;
        let added = stream.newly_contiguous.len();
        if !tcp
            || flow.is_none_or(|flow| {
                stream.flow_id != flow.flow.flow_id || stream.direction != flow.direction
            })
            || stream.end.is_some()
            || prefix.len() >= 0x8000_0000
            || added > prefix.len()
        {
            return Err(DetectionError::InconsistentReassembly);
        }
        let first_new = prefix.len() - added;
        let accepted = stream.payload_range;
        if (added != 0 && !std::ptr::eq(stream.newly_contiguous, &prefix[first_new..]))
            || accepted.is_some_and(|range| range.begin >= range.end || range.end > prefix.len())
        {
            return Err(DetectionError::InvalidPrefixRange);
        }
        let disabled = [
            ReassemblyIssue::Reset,
            ReassemblyIssue::SessionReuse,
            ReassemblyIssue::MemoryLimit,
        ]
        .iter()
        .any(|&issue| stream.issues.contains(issue));
        if ((packet.payload.is_empty() || disabled) && (accepted.is_some() || added != 0))
            || accepted.is_some_and(|range| range.end - range.begin > packet.payload.len())
            || (added != 0
                && accepted.is_none_or(|range| range.begin > first_new || range.end <= first_new))
        {
            return Err(DetectionError::InconsistentPayloadRange);
        }
    }
    Ok(())
}

fn related_ranges(stream: &ReassemblyUpdate<'_>) -> [Option<ByteRange>; 2] {
    let len = stream.contiguous_prefix.len();
    let added = stream.newly_contiguous.len();
    [
        stream.payload_range,
        (added != 0).then_some(ByteRange {
            begin: len - added,
            end: len,
        }),
    ]
}

impl Rule {
    fn matches_header(&self, packet: &ParsedPacket<'_>) -> bool {
        matches!(
            (self.protocol, packet.protocol),
            (RuleProtocol::Any, _)
                | (RuleProtocol::Tcp, TransportProtocol::Tcp)
                | (RuleProtocol::Udp, TransportProtocol::Udp)
        ) && self.src_port.is_none_or(|port| port == packet.src_port)
            && self.dst_port.is_none_or(|port| port == packet.dst_port)
    }
}

fn failure_table(pattern: &[u8]) -> Vec<usize> {
    let mut failure = vec![0; pattern.len()];
    let mut matched = 0;
    for index in 1..pattern.len() {
        while matched != 0 && pattern[index] != pattern[matched] {
            matched = failure[matched - 1];
        }
        if pattern[index] == pattern[matched] {
            matched += 1;
        }
        failure[index] = matched;
    }
    failure
}

/// Returns the last match end in the context that intersects the current segment.
fn last_match(rule: &Rule, bytes: &[u8], related: ByteRange) -> usize {
    if related.begin == related.end {
        return 0;
    }
    let content = rule.content.as_bytes();
    let context = content.len() - 1;
    let begin = related.begin.saturating_sub(context);
    let end = related.end + (bytes.len() - related.end).min(context);
    let mut matched = 0;
    let mut last = 0;
    for (offset, &byte) in bytes[begin..end].iter().enumerate() {
        while matched != 0 && byte != content[matched] {
            matched = rule.failure[matched - 1];
        }
        if byte == content[matched] {
            matched += 1;
        }
        if matched == content.len() {
            let match_end = begin + offset + 1;
            if match_end - matched < related.end && match_end > related.begin {
                last = match_end;
            }
            matched = rule.failure[matched - 1];
        }
    }
    last
}
