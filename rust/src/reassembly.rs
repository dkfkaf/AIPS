//! Bounded first-seen TCP byte streams, tracked independently in each direction.

use std::collections::{HashMap, hash_map::Entry};
use std::fmt;

use bitvec::{order::Lsb0, view::BitView};
use enum_map::EnumMap;
use enumflags2::{BitFlags, bitflags};

use crate::flow::{FlowDirection, FlowEndpoint, FlowKey, FlowObservation};
use crate::packet::{ParsedPacket, TcpMetadata};

const HALF_SPACE: u32 = 1 << 31;
const FIN: u8 = 0x01;
const SYN: u8 = 0x02;
const RST: u8 = 0x04;

// Keep public issue ordinals separate from the internal bit values.
macro_rules! reassembly_issues {
    ($($name:ident => $label:literal),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        pub enum ReassemblyIssue {
            $($name),+
        }

        #[bitflags]
        #[repr(u16)]
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        enum IssueFlag {
            $($name = 1 << ReassemblyIssue::$name as u16),+
        }

        impl ReassemblyIssue {
            pub const fn as_str(self) -> &'static str {
                match self { $(Self::$name => $label),+ }
            }

            const fn flag(self) -> IssueFlag {
                match self { $(Self::$name => IssueFlag::$name),+ }
            }
        }

        impl IssueFlag {
            fn issue(self) -> ReassemblyIssue {
                match self { $(Self::$name => ReassemblyIssue::$name),+ }
            }
        }
    };
}

reassembly_issues! {
    Midstream => "midstream",
    BeforeAnchor => "before_anchor",
    GapPending => "gap_pending",
    GapFilled => "gap_filled",
    Gap => "gap",
    OverlapConflict => "overlap_conflict",
    DepthLimit => "depth_limit",
    MemoryLimit => "memory_limit",
    CapacityLimit => "capacity_limit",
    SequenceAmbiguous => "sequence_ambiguous",
    InvalidSegment => "invalid_segment",
    SessionReuse => "session_reuse",
    Reset => "reset",
    IdleTimeout => "idle_timeout",
    CaptureEnd => "capture_end",
}

#[derive(Clone, Copy, Default, Eq, PartialEq)]
pub struct ReassemblyIssues(BitFlags<IssueFlag>);

impl fmt::Debug for ReassemblyIssues {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("ReassemblyIssues")
            .field(&self.0.bits())
            .finish()
    }
}

impl ReassemblyIssues {
    pub const fn is_empty(self) -> bool {
        self.0.bits_c() == 0
    }

    pub const fn contains(self, issue: ReassemblyIssue) -> bool {
        self.0.bits_c() & issue.flag() as u16 != 0
    }

    pub fn iter(self) -> impl Iterator<Item = ReassemblyIssue> {
        // enumflags2 iterates by bit position, which follows the original issue order.
        self.0.iter().map(IssueFlag::issue)
    }

    fn insert(&mut self, issue: ReassemblyIssue) {
        self.0.insert(issue.flag());
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReassemblyEnd {
    IdleTimeout,
    CaptureEnd,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ReassemblyError {
    #[error("Invalid TCP reassembly depth, memory or flow limit.")]
    InvalidConfig,
    #[error("Reassembly requires a consistent tracked IPv4 TCP packet.")]
    InvalidObservation,
    #[error("A TCP flow ID cannot change endpoints.")]
    ChangedEndpoints,
    #[error("Unable to allocate the TCP reassembly buffer.")]
    AllocationFailed,
}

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
    allocated_depth: usize,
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
        required: usize,
        config: &TcpReassemblyConfig,
        stats: &mut TcpReassemblyStats,
        events: &mut ReassemblyIssues,
    ) -> Result<bool, ReassemblyError> {
        if required <= self.allocated_depth {
            return Ok(true);
        }
        let old_len = self.buffer.len();
        let extra = |depth: usize| depth + depth.div_ceil(8) - old_len;
        let remaining = config.memory_bytes - stats.memory_bytes;
        let mut depth = required
            .max(1024)
            .next_power_of_two()
            .min(config.stream_bytes);
        // Do not reject a segment just because the next growth step would exceed the budget.
        if extra(depth) > remaining {
            depth = required;
        }
        let additional = extra(depth);
        if additional > remaining {
            self.note(ReassemblyIssue::MemoryLimit, events);
            self.disabled = true;
            stats.rejected += 1;
            return Ok(false);
        }
        self.buffer
            .try_reserve_exact(additional)
            .map_err(|_| ReassemblyError::AllocationFailed)?;
        self.buffer.resize(old_len + additional, 0);
        // Keep the received bitmap behind the prefix, including out-of-order bytes.
        self.buffer
            .copy_within(self.allocated_depth..old_len, depth);
        self.buffer[self.allocated_depth..depth.min(old_len)].fill(0);
        self.allocated_depth = depth;
        stats.memory_bytes += additional;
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
        self.allocated_depth = 0;
        self.contiguous = 0;
        self.stored = 0;
        self.highest_end = 0;
    }

    fn process(
        &mut self,
        payload: &[u8],
        tcp: TcpMetadata,
        grow: bool,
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
        let required = if grow {
            allowed_end.max(0) as usize
        } else {
            config.stream_bytes
        };
        if allowed_end > start && self.allocate(required, config, stats, events)? {
            let segment = &payload[(start - offset) as usize..(allowed_end - offset) as usize];
            let (data, bitmap) = self.buffer.split_at_mut(self.allocated_depth);
            let received = &mut bitmap.view_bits_mut::<Lsb0>()[..self.allocated_depth];
            let start = start as usize;
            let allowed_end = allowed_end as usize;
            let mut conflict = false;
            for (index, &byte) in (start..allowed_end).zip(segment) {
                if received[index] {
                    conflict |= data[index] != byte;
                } else {
                    data[index] = byte;
                    received.set(index, true);
                    self.stored += 1;
                    self.highest_end = self.highest_end.max(index + 1);
                }
            }
            self.contiguous += received[self.contiguous..].leading_ones();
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
    streams: EnumMap<FlowDirection, Stream>,
    reset: bool,
}

/// Consumes tracked TCP observations in FlowTable order. Each new flow ID must increase.
pub struct TcpReassembler {
    grow: bool,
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
            grow: false,
            flows: HashMap::new(),
            highest_id: 0,
            stats: TcpReassemblyStats::default(),
        })
    }

    /// Keep the same stream depth but reserve storage as data arrives.
    pub fn with_growing_buffers(mut self) -> Self {
        self.grow = true;
        self
    }

    pub fn observe(
        &mut self,
        observation: &FlowObservation,
        packet: &ParsedPacket<'_>,
    ) -> Result<ReassemblyUpdate<'_>, ReassemblyError> {
        let tcp = packet.tcp.ok_or(ReassemblyError::InvalidObservation)?;
        if packet.validate_shape().is_err() || !observation.matches_packet(packet) {
            return Err(ReassemblyError::InvalidObservation);
        }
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
                    streams: EnumMap::default(),
                    reset: false,
                })
            }
        };

        let stream = &mut entry.streams[direction];
        stream.seen = true;
        let old_contiguous = stream.contiguous;
        let old_gap = stream.gap_pending();
        let mut events = ReassemblyIssues::default();
        let mut payload_range = None;
        if tcp.flags & SYN != 0 && tcp.flags & (FIN | RST) != 0 {
            stream.note(ReassemblyIssue::InvalidSegment, &mut events);
        } else if entry.reset || tcp.flags & RST != 0 {
            entry.reset = true;
            for stream in entry.streams.values_mut() {
                stream.reset(&mut self.stats);
            }
            events.insert(ReassemblyIssue::Reset);
        } else {
            payload_range = stream.process(
                packet.payload,
                tcp,
                self.grow,
                &self.config,
                &mut self.stats,
                &mut events,
            )?;
        }

        let stream = &entry.streams[direction];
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
            .values()
            .map(|stream| stream.buffer.len())
            .sum::<usize>();
        let end_issue = match reason {
            ReassemblyEnd::IdleTimeout => ReassemblyIssue::IdleTimeout,
            ReassemblyEnd::CaptureEnd => ReassemblyIssue::CaptureEnd,
        };
        for (direction, stream) in &flow.streams {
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
