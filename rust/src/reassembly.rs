//! Bounded first-seen TCP byte streams, tracked independently in each direction.

use std::collections::{HashMap, hash_map::Entry};
use std::fmt;

use crate::flow::{FlowDirection, FlowEndpoint, FlowKey, FlowObservation, make_flow_key};
use crate::packet::{ParsedPacket, TcpMetadata, TransportProtocol};

const HALF_SPACE: u32 = 1 << 31;
const FIN: u8 = 0x01;
const SYN: u8 = 0x02;
const RST: u8 = 0x04;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReassemblyIssue {
    Midstream,
    BeforeAnchor,
    GapPending,
    GapFilled,
    Gap,
    OverlapConflict,
    DepthLimit,
    MemoryLimit,
    CapacityLimit,
    SequenceAmbiguous,
    InvalidSegment,
    SessionReuse,
    Reset,
    IdleTimeout,
    CaptureEnd,
}

impl ReassemblyIssue {
    const ORDERED: [Self; 15] = [
        Self::Midstream,
        Self::BeforeAnchor,
        Self::GapPending,
        Self::GapFilled,
        Self::Gap,
        Self::OverlapConflict,
        Self::DepthLimit,
        Self::MemoryLimit,
        Self::CapacityLimit,
        Self::SequenceAmbiguous,
        Self::InvalidSegment,
        Self::SessionReuse,
        Self::Reset,
        Self::IdleTimeout,
        Self::CaptureEnd,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Midstream => "midstream",
            Self::BeforeAnchor => "before_anchor",
            Self::GapPending => "gap_pending",
            Self::GapFilled => "gap_filled",
            Self::Gap => "gap",
            Self::OverlapConflict => "overlap_conflict",
            Self::DepthLimit => "depth_limit",
            Self::MemoryLimit => "memory_limit",
            Self::CapacityLimit => "capacity_limit",
            Self::SequenceAmbiguous => "sequence_ambiguous",
            Self::InvalidSegment => "invalid_segment",
            Self::SessionReuse => "session_reuse",
            Self::Reset => "reset",
            Self::IdleTimeout => "idle_timeout",
            Self::CaptureEnd => "capture_end",
        }
    }

    const fn mask(self) -> u16 {
        1 << self as u16
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ReassemblyIssues(u16);

impl ReassemblyIssues {
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub const fn contains(self, issue: ReassemblyIssue) -> bool {
        self.0 & issue.mask() != 0
    }

    pub fn iter(self) -> impl Iterator<Item = ReassemblyIssue> {
        ReassemblyIssue::ORDERED
            .into_iter()
            .filter(move |&issue| self.contains(issue))
    }

    fn insert(&mut self, issue: ReassemblyIssue) {
        self.0 |= issue.mask();
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReassemblyEnd {
    IdleTimeout,
    CaptureEnd,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReassemblyError {
    InvalidConfig,
    InvalidObservation,
    ChangedEndpoints,
    AllocationFailed,
}

impl fmt::Display for ReassemblyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidConfig => "Invalid TCP reassembly depth, memory or flow limit.",
            Self::InvalidObservation => "Reassembly requires a consistent tracked IPv4 TCP packet.",
            Self::ChangedEndpoints => "A TCP flow ID cannot change endpoints.",
            Self::AllocationFailed => "Unable to allocate the TCP reassembly buffer.",
        })
    }
}

impl std::error::Error for ReassemblyError {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TcpReassemblyConfig {
    pub stream_bytes: usize,
    pub memory_bytes: usize,
    pub max_flows: usize,
}

impl Default for TcpReassemblyConfig {
    fn default() -> Self {
        Self {
            stream_bytes: 65_536,
            memory_bytes: 134_217_728,
            max_flows: 10_000,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ByteRange {
    pub begin: usize,
    pub end: usize,
}

#[derive(Debug, Eq, PartialEq)]
pub struct ReassemblyUpdate<'a> {
    pub flow_id: u64,
    pub direction: FlowDirection,
    pub contiguous_prefix: &'a [u8],
    pub newly_contiguous: &'a [u8],
    pub pending_bytes: usize,
    pub issues: ReassemblyIssues,
    pub events: ReassemblyIssues,
    pub fin_seen: bool,
    /// The observed FIN boundary has no preceding gap.
    pub closed: bool,
    pub end: Option<ReassemblyEnd>,
    /// Current payload positions visible in the retained prefix, including retransmissions.
    pub payload_range: Option<ByteRange>,
}

impl ReassemblyUpdate<'_> {
    fn empty(flow_id: u64, direction: FlowDirection) -> Self {
        Self {
            flow_id,
            direction,
            contiguous_prefix: &[],
            newly_contiguous: &[],
            pending_bytes: 0,
            issues: ReassemblyIssues::default(),
            events: ReassemblyIssues::default(),
            fin_seen: false,
            closed: false,
            end: None,
            payload_range: None,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TcpReassemblyStats {
    pub bytes_emitted: u64,
    pub overlap_conflicts: u64,
    pub rejected: u64,
    pub active_flows: usize,
    pub memory_bytes: usize,
    pub peak_memory_bytes: usize,
}

#[derive(Default)]
struct Stream {
    seen: bool,
    disabled: bool,
    anchor: Option<u32>,
    syn_sequence: Option<u32>,
    fin_offset: Option<usize>,
    // The budget counts both the data prefix and the bitmap in this buffer.
    buffer: Vec<u8>,
    contiguous: usize,
    stored: usize,
    highest_end: usize,
    issues: ReassemblyIssues,
}

impl Stream {
    fn gap_pending(&self) -> bool {
        !self.issues.contains(ReassemblyIssue::Reset)
            && (self.stored > self.contiguous
                || self.fin_offset.is_some_and(|fin| fin > self.contiguous))
    }

    fn note(&mut self, issue: ReassemblyIssue, events: &mut ReassemblyIssues) {
        self.issues.insert(issue);
        events.insert(issue);
    }

    fn snapshot(&self, flow_id: u64, direction: FlowDirection) -> ReassemblyUpdate<'_> {
        let mut update = ReassemblyUpdate::empty(flow_id, direction);
        update.contiguous_prefix = &self.buffer[..self.contiguous];
        update.pending_bytes = self.stored - self.contiguous;
        update.issues = self.issues;
        if self.gap_pending() {
            update.issues.insert(ReassemblyIssue::GapPending);
        }
        update.fin_seen = self.fin_offset.is_some();
        update.closed = !self.issues.contains(ReassemblyIssue::Reset)
            && self.fin_offset == Some(self.contiguous);
        update
    }

    fn allocate(
        &mut self,
        config: &TcpReassemblyConfig,
        stats: &mut TcpReassemblyStats,
        events: &mut ReassemblyIssues,
    ) -> Result<bool, ReassemblyError> {
        if !self.buffer.is_empty() {
            return Ok(true);
        }
        let bytes = config.stream_bytes + config.stream_bytes.div_ceil(8);
        if bytes > config.memory_bytes - stats.memory_bytes {
            self.note(ReassemblyIssue::MemoryLimit, events);
            self.disabled = true;
            stats.rejected += 1;
            return Ok(false);
        }
        self.buffer
            .try_reserve_exact(bytes)
            .map_err(|_| ReassemblyError::AllocationFailed)?;
        self.buffer.resize(bytes, 0);
        stats.memory_bytes += bytes;
        stats.peak_memory_bytes = stats.peak_memory_bytes.max(stats.memory_bytes);
        Ok(true)
    }

    fn reset(&mut self, stats: &mut TcpReassemblyStats) {
        if self.gap_pending() {
            self.issues.insert(ReassemblyIssue::Gap);
        }
        self.issues.insert(ReassemblyIssue::Reset);
        self.disabled = true;
        stats.memory_bytes -= self.buffer.len();
        self.buffer = Vec::new();
        self.contiguous = 0;
        self.stored = 0;
        self.highest_end = 0;
    }

    fn process(
        &mut self,
        payload: &[u8],
        tcp: TcpMetadata,
        config: &TcpReassemblyConfig,
        stats: &mut TcpReassemblyStats,
        events: &mut ReassemblyIssues,
    ) -> Result<Option<ByteRange>, ReassemblyError> {
        let syn = tcp.flags & SYN != 0;
        let fin = tcp.flags & FIN != 0;
        let data_sequence = tcp.sequence_number.wrapping_add(u32::from(syn));
        if syn {
            if self
                .syn_sequence
                .is_some_and(|seq| seq != tcp.sequence_number)
                || self.anchor.is_some_and(|anchor| anchor != data_sequence)
            {
                self.note(ReassemblyIssue::SessionReuse, events);
                self.disabled = true;
                return Ok(None);
            }
            self.syn_sequence = Some(tcp.sequence_number);
            self.anchor = Some(data_sequence);
        }
        if self.disabled || (payload.is_empty() && !fin) {
            return Ok(None);
        }

        let anchor = match self.anchor {
            Some(anchor) => anchor,
            None => {
                self.anchor = Some(data_sequence);
                self.note(ReassemblyIssue::Midstream, events);
                data_sequence
            }
        };
        let delta = data_sequence.wrapping_sub(anchor);
        // Interpret the modular distance as signed, excluding the ambiguous half-space.
        let offset = i64::from(delta as i32);
        let end = offset + payload.len() as i64;
        if delta == HALF_SPACE || end >= i64::from(HALF_SPACE) {
            self.note(ReassemblyIssue::SequenceAmbiguous, events);
            return Ok(None);
        }
        if offset < 0 {
            self.note(ReassemblyIssue::BeforeAnchor, events);
        }
        if fin
            && (end < self.highest_end as i64
                || self
                    .fin_offset
                    .is_some_and(|recorded| recorded as i64 != end))
        {
            self.note(ReassemblyIssue::InvalidSegment, events);
            return Ok(None);
        }
        let depth = config.stream_bytes as i64;
        if end > depth {
            self.note(ReassemblyIssue::DepthLimit, events);
        }
        let mut allowed_end = end.min(depth);
        if let Some(fin) = self.fin_offset
            && end > fin as i64
        {
            self.note(ReassemblyIssue::InvalidSegment, events);
            allowed_end = allowed_end.min(fin as i64);
        }

        let start = offset.max(0);
        let mut accepted = None;
        if allowed_end > start && self.allocate(config, stats, events)? {
            let segment = &payload[(start - offset) as usize..(allowed_end - offset) as usize];
            let (data, bitmap) = self.buffer.split_at_mut(config.stream_bytes);
            let start = start as usize;
            let allowed_end = allowed_end as usize;
            let mut conflict = false;
            for (index, &byte) in (start..allowed_end).zip(segment) {
                let present = &mut bitmap[index / 8];
                let mask = 1 << (index % 8);
                if *present & mask != 0 {
                    conflict |= data[index] != byte;
                } else {
                    data[index] = byte;
                    *present |= mask;
                    self.stored += 1;
                    self.highest_end = self.highest_end.max(index + 1);
                }
            }
            while self.contiguous < config.stream_bytes
                && bitmap[self.contiguous / 8] & (1 << (self.contiguous % 8)) != 0
            {
                self.contiguous += 1;
            }
            if conflict {
                self.note(ReassemblyIssue::OverlapConflict, events);
                stats.overlap_conflicts += 1;
            }
            let visible_end = allowed_end.min(self.contiguous);
            if visible_end > start {
                accepted = Some(ByteRange {
                    begin: start,
                    end: visible_end,
                });
            }
        }
        if fin {
            self.fin_offset = Some(end as usize);
        }
        Ok(accepted)
    }
}

struct TrackedFlow {
    key: FlowKey,
    first_source: FlowEndpoint,
    streams: [Stream; 2],
    reset: bool,
}

/// Consumes tracked TCP observations in FlowTable order. Each new flow ID must increase.
pub struct TcpReassembler {
    config: TcpReassemblyConfig,
    flows: HashMap<u64, TrackedFlow>,
    highest_id: u64,
    stats: TcpReassemblyStats,
}

impl TcpReassembler {
    pub fn new(config: TcpReassemblyConfig) -> Result<Self, ReassemblyError> {
        if !(1..HALF_SPACE as usize).contains(&config.stream_bytes)
            || config.memory_bytes == 0
            || config.max_flows == 0
        {
            return Err(ReassemblyError::InvalidConfig);
        }
        Ok(Self {
            config,
            flows: HashMap::new(),
            highest_id: 0,
            stats: TcpReassemblyStats::default(),
        })
    }

    pub fn observe(
        &mut self,
        observation: &FlowObservation,
        packet: &ParsedPacket<'_>,
    ) -> Result<ReassemblyUpdate<'_>, ReassemblyError> {
        let tcp = validate_observation(observation, packet)?;
        let id = observation.flow.flow_id;
        let direction = observation.direction;
        let at_capacity = self.flows.len() >= self.config.max_flows;
        let entry = match self.flows.entry(id) {
            Entry::Occupied(entry) => {
                let flow = entry.into_mut();
                if flow.key != observation.flow.key
                    || flow.first_source != observation.flow.first_source
                {
                    return Err(ReassemblyError::ChangedEndpoints);
                }
                flow
            }
            Entry::Vacant(entry) => {
                let retired = id <= self.highest_id;
                self.highest_id = self.highest_id.max(id);
                if retired || at_capacity {
                    self.stats.rejected += 1;
                    let mut update = ReassemblyUpdate::empty(id, direction);
                    update.issues.insert(ReassemblyIssue::CapacityLimit);
                    update.events = update.issues;
                    return Ok(update);
                }
                entry.insert(TrackedFlow {
                    key: observation.flow.key,
                    first_source: observation.flow.first_source,
                    streams: [Stream::default(), Stream::default()],
                    reset: false,
                })
            }
        };

        let index = match direction {
            FlowDirection::Forward => 0,
            FlowDirection::Backward => 1,
        };
        let stream = &mut entry.streams[index];
        stream.seen = true;
        let old_contiguous = stream.contiguous;
        let old_gap = stream.gap_pending();
        let mut events = ReassemblyIssues::default();
        let mut payload_range = None;
        if tcp.flags & SYN != 0 && tcp.flags & (FIN | RST) != 0 {
            stream.note(ReassemblyIssue::InvalidSegment, &mut events);
        } else if entry.reset || tcp.flags & RST != 0 {
            entry.reset = true;
            for stream in &mut entry.streams {
                stream.reset(&mut self.stats);
            }
            events.insert(ReassemblyIssue::Reset);
        } else {
            payload_range = stream.process(
                packet.payload,
                tcp,
                &self.config,
                &mut self.stats,
                &mut events,
            )?;
        }

        let stream = &entry.streams[index];
        let mut update = stream.snapshot(id, direction);
        if !entry.reset {
            if stream.contiguous > old_contiguous {
                update.newly_contiguous = &update.contiguous_prefix[old_contiguous..];
                self.stats.bytes_emitted += update.newly_contiguous.len() as u64;
            }
            let new_gap = stream.gap_pending();
            if old_gap != new_gap {
                events.insert(if new_gap {
                    ReassemblyIssue::GapPending
                } else {
                    ReassemblyIssue::GapFilled
                });
            }
        }
        update.events = events;
        update.payload_range = payload_range;
        Ok(update)
    }

    /// Removes the flow and provides borrowed final snapshots for directions seen in the capture.
    pub fn finish_flow(
        &mut self,
        flow_id: u64,
        reason: ReassemblyEnd,
        mut sink: impl FnMut(ReassemblyUpdate<'_>),
    ) {
        let Some(flow) = self.flows.remove(&flow_id) else {
            return;
        };
        // Update accounting before invoking the sink so unwinding still releases the flow.
        self.stats.memory_bytes -= flow
            .streams
            .iter()
            .map(|stream| stream.buffer.len())
            .sum::<usize>();
        let end_issue = match reason {
            ReassemblyEnd::IdleTimeout => ReassemblyIssue::IdleTimeout,
            ReassemblyEnd::CaptureEnd => ReassemblyIssue::CaptureEnd,
        };
        for (direction, stream) in [FlowDirection::Forward, FlowDirection::Backward]
            .into_iter()
            .zip(&flow.streams)
        {
            if !stream.seen {
                continue;
            }
            let mut update = stream.snapshot(flow_id, direction);
            if stream.gap_pending() {
                update.issues.insert(ReassemblyIssue::Gap);
            }
            if !update.closed {
                update.issues.insert(end_issue);
            }
            update.end = Some(reason);
            sink(update);
        }
    }

    pub fn stats(&self) -> TcpReassemblyStats {
        TcpReassemblyStats {
            active_flows: self.flows.len(),
            ..self.stats
        }
    }
}

fn validate_observation(
    observation: &FlowObservation,
    packet: &ParsedPacket<'_>,
) -> Result<TcpMetadata, ReassemblyError> {
    let flow = &observation.flow;
    let source = FlowEndpoint {
        ip: packet.src_ip,
        port: packet.src_port,
    };
    let direction = if source == flow.first_source {
        FlowDirection::Forward
    } else {
        FlowDirection::Backward
    };
    let ip_length = usize::from(packet.ip_total_length);
    if flow.flow_id == 0
        || packet.protocol != TransportProtocol::Tcp
        || packet.captured_at_us < 0
        || !valid_header_length(packet.ip_header_bytes)
        || !valid_header_length(packet.transport_header_bytes)
        || ip_length.checked_sub(packet.ip_header_bytes + packet.transport_header_bytes)
            != Some(packet.payload.len())
        || flow.key != make_flow_key(packet)
        || (flow.first_source != flow.key.low && flow.first_source != flow.key.high)
        || observation.direction != direction
    {
        return Err(ReassemblyError::InvalidObservation);
    }
    packet.tcp.ok_or(ReassemblyError::InvalidObservation)
}

fn valid_header_length(bytes: usize) -> bool {
    (20..=60).contains(&bytes) && bytes.is_multiple_of(4)
}
