//! Bidirectional IPv4 flow tracking with bounded state and capture-time expiry.

use std::collections::HashMap;
use std::fmt;

use crate::packet::{ParsedPacket, TransportProtocol};

const TCP_FIN: u8 = 0x01;
const TCP_SYN: u8 = 0x02;
const TCP_RST: u8 = 0x04;
const TCP_PSH: u8 = 0x08;
const TCP_ACK: u8 = 0x10;

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct FlowEndpoint {
    pub ip: u32,
    pub port: u16,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct FlowKey {
    pub low: FlowEndpoint,
    pub high: FlowEndpoint,
    pub protocol: TransportProtocol,
}

/// Canonical endpoint ordering identifies the tuple independently of its observed direction.
pub fn make_flow_key(packet: &ParsedPacket<'_>) -> FlowKey {
    let source = source_endpoint(packet);
    let destination = FlowEndpoint {
        ip: packet.dst_ip,
        port: packet.dst_port,
    };
    FlowKey {
        low: source.min(destination),
        high: source.max(destination),
        protocol: packet.protocol,
    }
}

fn source_endpoint(packet: &ParsedPacket<'_>) -> FlowEndpoint {
    FlowEndpoint {
        ip: packet.src_ip,
        port: packet.src_port,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FlowDirection {
    Forward,
    Backward,
}

impl FlowDirection {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Forward => "fwd",
            Self::Backward => "bwd",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TcpFlowState {
    Observed,
    SynSeen,
    Established,
    Closing,
    Closed,
    Reset,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FlowDirectionStats {
    pub packets: u64,
    pub bytes: u64,
    pub iat_sum_us: u64,
    pub iat_samples: u64,
    pub last_seen_us: Option<i64>,
    pub syn_count: u64,
    pub ack_count: u64,
    pub fin_count: u64,
    pub rst_count: u64,
    pub psh_count: u64,
}

/// Owned metadata that remains valid after changes to the table.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FlowSnapshot {
    pub flow_id: u64,
    pub key: FlowKey,
    pub first_source: FlowEndpoint,
    pub first_seen_us: i64,
    pub last_seen_us: i64,
    pub fwd: FlowDirectionStats,
    pub bwd: FlowDirectionStats,
    pub tcp_state: Option<TcpFlowState>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FlowObservation {
    pub flow: FlowSnapshot,
    pub direction: FlowDirection,
    pub created: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FlowError {
    InvalidConfiguration,
    InvalidPacket,
    InvalidExpirationTime,
    CounterOverflow,
}

impl fmt::Display for FlowError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::InvalidConfiguration => "Flow capacity and idle timeout must be positive.",
            Self::InvalidPacket => "Flow tracking requires valid IPv4 TCP/UDP metadata.",
            Self::InvalidExpirationTime => "Flow expiration time cannot be negative.",
            Self::CounterOverflow => "Flow counter or identifier overflow.",
        };
        formatter.write_str(message)
    }
}

impl std::error::Error for FlowError {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FlowTableConfig {
    pub max_entries: usize,
    pub idle_timeout_us: i64,
}

impl Default for FlowTableConfig {
    fn default() -> Self {
        Self {
            max_entries: 10_000,
            idle_timeout_us: 120_000_000,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FlowTableStats {
    pub created: u64,
    pub expired: u64,
    pub rejected: u64,
    pub active: usize,
}

#[derive(Clone, Copy)]
struct Entry {
    snapshot: FlowSnapshot,
    last_activity_us: i64,
    syn_initiator: Option<FlowDirection>,
    syn_ack_seen: bool,
    forward_fin: bool,
    backward_fin: bool,
}

pub struct FlowTable {
    config: FlowTableConfig,
    flows: HashMap<FlowKey, Entry>,
    watermark_us: i64,
    created: u64,
    expired: u64,
    rejected: u64,
}

impl FlowTable {
    pub fn new(config: FlowTableConfig) -> Result<Self, FlowError> {
        if config.max_entries == 0 || config.idle_timeout_us <= 0 {
            return Err(FlowError::InvalidConfiguration);
        }
        Ok(Self {
            config,
            flows: HashMap::new(),
            watermark_us: 0,
            created: 0,
            expired: 0,
            rejected: 0,
        })
    }

    /// Observes a packet after expiring idle entries. A full table returns None for new tuples.
    pub fn observe(
        &mut self,
        packet: &ParsedPacket<'_>,
        mut on_expire: impl FnMut(&FlowSnapshot),
    ) -> Result<Option<FlowObservation>, FlowError> {
        self.try_observe(packet, |flow| {
            on_expire(flow);
            Ok(())
        })
    }

    /// Stops before observing the packet if an expiry callback fails.
    pub fn try_observe<E: From<FlowError>>(
        &mut self,
        packet: &ParsedPacket<'_>,
        on_expire: impl FnMut(&FlowSnapshot) -> Result<(), E>,
    ) -> Result<Option<FlowObservation>, E> {
        let tcp = packet.protocol == TransportProtocol::Tcp;
        if packet.captured_at_us < 0
            || tcp != packet.tcp.is_some()
            || packet.ip_total_length < if tcp { 40 } else { 28 }
        {
            return Err(FlowError::InvalidPacket.into());
        }
        self.try_expire(packet.captured_at_us, on_expire)?;

        let key = make_flow_key(packet);
        let source = source_endpoint(packet);
        if let Some(entry) = self.flows.get_mut(&key) {
            let direction = if source == entry.snapshot.first_source {
                FlowDirection::Forward
            } else {
                FlowDirection::Backward
            };
            // Commit an updated snapshot only after all checked counters succeed.
            let mut updated = *entry;
            updated.update(packet, direction)?;
            updated.last_activity_us = self.watermark_us;
            *entry = updated;
            return Ok(Some(FlowObservation {
                flow: updated.snapshot,
                direction,
                created: false,
            }));
        }
        if self.flows.len() >= self.config.max_entries {
            self.rejected = checked_add(self.rejected, 1)?;
            return Ok(None);
        }

        let flow_id = checked_add(self.created, 1)?;
        let mut entry = Entry {
            snapshot: FlowSnapshot {
                flow_id,
                key,
                first_source: source,
                first_seen_us: packet.captured_at_us,
                last_seen_us: packet.captured_at_us,
                fwd: FlowDirectionStats::default(),
                bwd: FlowDirectionStats::default(),
                tcp_state: tcp.then_some(TcpFlowState::Observed),
            },
            last_activity_us: self.watermark_us,
            syn_initiator: None,
            syn_ack_seen: false,
            forward_fin: false,
            backward_fin: false,
        };
        entry.update(packet, FlowDirection::Forward)?;
        self.flows.insert(key, entry);
        self.created = flow_id;

        Ok(Some(FlowObservation {
            flow: entry.snapshot,
            direction: FlowDirection::Forward,
            created: true,
        }))
    }

    /// Expires entries idle for at least the configured timeout at the capture watermark.
    pub fn expire(
        &mut self,
        now_us: i64,
        mut on_expire: impl FnMut(&FlowSnapshot),
    ) -> Result<usize, FlowError> {
        self.try_expire(now_us, |flow| {
            on_expire(flow);
            Ok(())
        })
    }

    /// Calls the sink before removal. On error the failed entry remains and prior erasures count.
    pub fn try_expire<E: From<FlowError>>(
        &mut self,
        now_us: i64,
        mut on_expire: impl FnMut(&FlowSnapshot) -> Result<(), E>,
    ) -> Result<usize, E> {
        if now_us < 0 {
            return Err(FlowError::InvalidExpirationTime.into());
        }
        self.watermark_us = self.watermark_us.max(now_us);
        let mut removed = 0;
        let mut failure = None;
        self.flows.retain(|_, entry| {
            if failure.is_some()
                || self.watermark_us - entry.last_activity_us < self.config.idle_timeout_us
            {
                return true;
            }
            match on_expire(&entry.snapshot) {
                Ok(()) => {
                    removed += 1;
                    // A flow can expire only once, so this is bounded by the checked ID counter.
                    self.expired += 1;
                    false
                }
                Err(error) => {
                    failure = Some(error);
                    true
                }
            }
        });
        failure.map_or(Ok(removed), Err)
    }

    pub fn find(&self, key: &FlowKey) -> Option<FlowSnapshot> {
        self.flows.get(key).map(|entry| entry.snapshot)
    }

    pub fn visit(&self, mut visitor: impl FnMut(&FlowSnapshot)) {
        for entry in self.flows.values() {
            visitor(&entry.snapshot);
        }
    }

    pub fn stats(&self) -> FlowTableStats {
        FlowTableStats {
            created: self.created,
            expired: self.expired,
            rejected: self.rejected,
            active: self.flows.len(),
        }
    }
}

impl Entry {
    fn update(
        &mut self,
        packet: &ParsedPacket<'_>,
        direction: FlowDirection,
    ) -> Result<(), FlowError> {
        let flow = &mut self.snapshot;
        let stats = match direction {
            FlowDirection::Forward => &mut flow.fwd,
            FlowDirection::Backward => &mut flow.bwd,
        };
        stats.packets = checked_add(stats.packets, 1)?;
        stats.bytes = checked_add(stats.bytes, u64::from(packet.ip_total_length))?;
        if let Some(last_seen_us) = stats.last_seen_us {
            let delta = (packet.captured_at_us - last_seen_us).max(0) as u64;
            stats.iat_sum_us = checked_add(stats.iat_sum_us, delta)?;
            stats.iat_samples = checked_add(stats.iat_samples, 1)?;
            stats.last_seen_us = Some(last_seen_us.max(packet.captured_at_us));
        } else {
            stats.last_seen_us = Some(packet.captured_at_us);
        }
        flow.first_seen_us = flow.first_seen_us.min(packet.captured_at_us);
        flow.last_seen_us = flow.last_seen_us.max(packet.captured_at_us);

        if let Some(tcp) = packet.tcp {
            let flags = tcp.flags;
            stats.syn_count = checked_add(stats.syn_count, u64::from(flags & TCP_SYN != 0))?;
            stats.ack_count = checked_add(stats.ack_count, u64::from(flags & TCP_ACK != 0))?;
            stats.fin_count = checked_add(stats.fin_count, u64::from(flags & TCP_FIN != 0))?;
            stats.rst_count = checked_add(stats.rst_count, u64::from(flags & TCP_RST != 0))?;
            stats.psh_count = checked_add(stats.psh_count, u64::from(flags & TCP_PSH != 0))?;
            self.update_tcp_state(flags, direction);
        }
        Ok(())
    }

    fn update_tcp_state(&mut self, flags: u8, direction: FlowDirection) {
        let Some(state) = &mut self.snapshot.tcp_state else {
            return;
        };
        if *state == TcpFlowState::Reset {
            return;
        }
        if flags & TCP_RST != 0 {
            *state = TcpFlowState::Reset;
            return;
        }
        if flags & TCP_FIN != 0 {
            match direction {
                FlowDirection::Forward => self.forward_fin = true,
                FlowDirection::Backward => self.backward_fin = true,
            }
            *state = if self.forward_fin && self.backward_fin {
                TcpFlowState::Closed
            } else {
                TcpFlowState::Closing
            };
            return;
        }
        if matches!(
            *state,
            TcpFlowState::Closing | TcpFlowState::Closed | TcpFlowState::Established
        ) {
            return;
        }

        let syn = flags & TCP_SYN != 0;
        let ack = flags & TCP_ACK != 0;
        if syn {
            *state = TcpFlowState::SynSeen;
            if !ack && self.syn_initiator.is_none() {
                self.syn_initiator = Some(direction);
            } else if ack
                && self
                    .syn_initiator
                    .is_some_and(|initiator| direction != initiator)
            {
                self.syn_ack_seen = true;
            }
        } else if ack && self.syn_ack_seen && self.syn_initiator == Some(direction) {
            *state = TcpFlowState::Established;
        }
    }
}

fn checked_add(value: u64, amount: u64) -> Result<u64, FlowError> {
    value.checked_add(amount).ok_or(FlowError::CounterOverflow)
}
