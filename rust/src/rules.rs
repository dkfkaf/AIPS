//! Validated JSON rules and bounded per-flow stream matching.

use std::collections::{HashMap, hash_map::Entry};

use memchr::memmem::FinderRev;

use enum_map::EnumMap;

use crate::flow::{FlowDirection, FlowEndpoint, FlowKey, FlowObservation, make_flow_key};
use crate::packet::{ParsedPacket, TransportProtocol};
use crate::reassembly::{ByteRange, ReassemblyIssue, ReassemblyUpdate};

mod load;

pub use load::RuleLoadError;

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
    pattern: FinderRev<'static>,
    message: String,
    stream_index: Option<usize>,
}

#[derive(Debug, Default)]
pub struct RuleSet {
    rules: Vec<Rule>,
    stream_rule_count: usize,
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

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum DetectionError {
    #[error("Rule state capacity and memory must be positive.")]
    InvalidConfiguration,
    #[error("Invalid parsed packet for rule inspection.")]
    InvalidPacket,
    #[error("Inconsistent payload length for rule inspection.")]
    InconsistentPayloadLength,
    #[error("Inconsistent flow context for rules.")]
    InconsistentFlow,
    #[error("Inconsistent reassembly context for rules.")]
    InconsistentReassembly,
    #[error("Invalid related prefix range for rules.")]
    InvalidPrefixRange,
    #[error("Reassembly ranges cannot be produced by this payload.")]
    InconsistentPayloadRange,
    #[error("Rule flow ID cannot change endpoints.")]
    ChangedEndpoints,
    #[error("Stream rule flow capacity or retired ID violation.")]
    FlowStateLimit,
    #[error("Stream rule watermark memory limit exceeded.")]
    MemoryStateLimit,
    #[error("Unable to allocate stream rule watermarks.")]
    AllocationFailed,
}

impl DetectionError {
    pub const fn is_state_limit(self) -> bool {
        matches!(self, Self::FlowStateLimit | Self::MemoryStateLimit)
    }
}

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
    ends: EnumMap<FlowDirection, Vec<u64>>,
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
                        ends: EnumMap::default(),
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
                let watermarks = &mut state.ends[flow.direction];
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
                entry.ends.values().map(Vec::len).sum::<usize>() * size_of::<u64>();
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

/// Returns the last match end in the context that intersects the current segment.
fn last_match(rule: &Rule, bytes: &[u8], related: ByteRange) -> usize {
    if related.begin == related.end {
        return 0;
    }
    let length = rule.pattern.needle().len();
    // With at most length - 1 extra bytes on either side, every match intersects the segment.
    let context = length - 1;
    let begin = related.begin.saturating_sub(context);
    let end = related.end.saturating_add(context).min(bytes.len());
    rule.pattern
        .rfind(&bytes[begin..end])
        .map_or(0, |offset| begin + offset + length)
}
