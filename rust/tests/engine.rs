use std::mem::size_of;

use miniips::engine::{Engine, EngineConfig, EngineEnd, FlowEndReason};
use miniips::flow::FlowTableConfig;
use miniips::packet::{PacketEnvelope, PacketLayer, ParseError};
use miniips::reassembly::ReassemblyEnd;
use miniips::rules::RuleSet;

const IDLE_TIMEOUT_US: i64 = 10;
const RULE_STATE_BYTES: usize = size_of::<u64>();

#[test]
fn ai_schedule_resets_both_clocks_and_deduplicates_last_packet() {
    let mut clock = miniips::ai::Schedule::default();
    let mut engine = engine(None);
    let mut flow = engine
        .inspect(envelope(&HELLO_PACKET, 0))
        .unwrap()
        .flow
        .unwrap()
        .flow;
    assert!(clock.observe(&flow, 0, false).is_none());
    flow.fwd.packets = 20;
    flow.last_seen_us = 2_000_000;
    assert_eq!(
        clock.observe(&flow, 2_000_000, false).unwrap().trigger,
        "time_and_packets"
    );
    flow.fwd.packets = 39;
    flow.last_seen_us = 3_999_999;
    assert!(clock.observe(&flow, 3_999_999, false).is_none());
    flow.fwd.packets = 40;
    assert_eq!(
        clock.observe(&flow, 3_999_999, false).unwrap().trigger,
        "packets"
    );
    assert!(clock.observe(&flow, 3_999_999, true).is_none());
    flow.fwd.packets += 1;
    let last = clock.observe(&flow, 124_000_000, true).unwrap();
    assert_eq!(
        (last.snapshot_id, last.trigger, last.observed_at_us),
        (3, "final", 3_999_999)
    );
}

// IPv4/TCP portion of the parser's HELLO fixture, with documentation addresses.
const HELLO_PACKET: [u8; 45] = [
    0x45, 0x00, 0x00, 0x2d, 0x12, 0x34, 0x40, 0x00, 0x40, 0x06, 0x3c, 0x60, 0xc0, 0x00, 0x02, 0x01,
    0xc6, 0x33, 0x64, 0x02, 0x30, 0x39, 0x1f, 0x90, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
    0x50, 0x18, 0x40, 0x00, 0x40, 0x21, 0x00, 0x00, b'H', b'E', b'L', b'L', b'O',
];

fn envelope(bytes: &[u8], captured_at_us: i64) -> PacketEnvelope<'_> {
    PacketEnvelope {
        bytes,
        original_length: u32::try_from(bytes.len()).unwrap(),
        captured_at_us,
        layer: PacketLayer::Ipv4,
    }
}

fn engine(rules: Option<RuleSet>) -> Engine {
    Engine::new(
        EngineConfig {
            flows: FlowTableConfig {
                max_entries: 1,
                idle_timeout_us: IDLE_TIMEOUT_US,
            },
            tcp_stream_bytes: 64,
            tcp_memory_bytes: 4_096,
            rule_state_bytes: RULE_STATE_BYTES,
        },
        rules,
    )
    .unwrap()
}

fn hello_stream_rule() -> RuleSet {
    RuleSet::parse(
        br#"{"rules":[{"sid":1,"enabled":true,"priority":100,"action":"alert",
        "protocol":"tcp","scope":"stream","content":"HELLO","message":"Greeting"}]}"#,
    )
    .unwrap()
}

#[test]
fn inspect_expires_idle_flow_before_observing_the_same_tuple() {
    let mut engine = engine(Some(hello_stream_rule()));
    let first = engine.inspect(envelope(&HELLO_PACKET, 1)).unwrap();
    let previous = first.flow.unwrap().flow;
    assert!(first.expired.is_empty());
    assert_eq!(first.decision.unwrap().matches.len(), 1);
    assert_eq!(engine.stats().rules.state_bytes, RULE_STATE_BYTES);

    let next = engine
        .inspect(envelope(&HELLO_PACKET, 1 + IDLE_TIMEOUT_US))
        .unwrap();
    assert_eq!(next.expired.len(), 1);
    let expired = &next.expired[0];
    assert_eq!(expired.flow, previous);
    assert_eq!(expired.reason, FlowEndReason::Expired);
    let stream = expired.streams[0].unwrap();
    assert_eq!(stream.end, Some(ReassemblyEnd::IdleTimeout));
    assert_eq!(stream.bytes, b"HELLO".len());
    assert!(expired.streams[1].is_none());

    let current = next.flow.unwrap();
    assert!(current.created);
    assert_eq!(current.flow.key, previous.key);
    assert!(current.flow.flow_id > previous.flow_id);
    assert_eq!(next.decision.unwrap().matches.len(), 1);
    let stats = engine.stats();
    assert_eq!(stats.flow.expired, 1);
    assert_eq!(stats.flow.active, 1);
    assert_eq!(stats.tcp.active_flows, 1);
    assert_eq!(stats.rules.state_bytes, RULE_STATE_BYTES);
}

#[test]
fn inspect_advances_expiry_when_packet_parsing_fails() {
    let mut engine = engine(None);
    let first = engine.inspect(envelope(&HELLO_PACKET, 1)).unwrap();
    let previous = first.flow.unwrap().flow;
    let invalid = engine.inspect(envelope(&[], 1 + IDLE_TIMEOUT_US)).unwrap();

    assert_eq!(invalid.parse_error, Some(ParseError::TruncatedIpv4Header));
    assert_eq!(invalid.watermark_us, 1 + IDLE_TIMEOUT_US);
    assert!(invalid.flow.is_none());
    assert_eq!(invalid.expired.len(), 1);
    assert_eq!(invalid.expired[0].flow, previous);
    assert_eq!(invalid.expired[0].reason, FlowEndReason::Expired);
    assert_eq!(engine.stats().flow.active, 0);
    assert_eq!(engine.stats().tcp.memory_bytes, 0);
}

#[test]
fn fatal_rule_state_error_rejects_further_inspection_and_aborts_finish() {
    let mut engine = engine(Some(hello_stream_rule()));
    let first = engine.inspect(envelope(&HELLO_PACKET, 1)).unwrap();
    let flow_id = first.flow.unwrap().flow.flow_id;
    assert_eq!(first.decision.unwrap().matches.len(), 1);
    assert_eq!(engine.stats().rules.state_bytes, RULE_STATE_BYTES);

    // Reverse the endpoints to use the same flow's other rule watermark array.
    let mut reverse = HELLO_PACKET;
    reverse[12..20].rotate_left(4);
    reverse[20..24].rotate_left(2);
    let result = engine.inspect(envelope(&reverse, 2)).unwrap();
    assert_eq!(result.flow.unwrap().flow.flow_id, flow_id);
    assert!(result.decision.is_none());
    let error = result.processing_error.unwrap();
    assert_eq!(error.domain, "detection");
    assert_eq!(error.reason, "state_limit");
    assert!(engine.inspect(envelope(&HELLO_PACKET, 3)).is_err());

    let finish = engine.finish(EngineEnd::Eof);
    assert_eq!(finish.reason, EngineEnd::Aborted);
    assert!(!finish.stats.capture_complete);
    assert_eq!(finish.stats.packets, 2);
    assert_eq!(finish.stats.processing_errors, 1);
    assert_eq!(finish.stats.tcp.memory_bytes, 0);
    assert_eq!(finish.stats.rules.state_bytes, 0);
    assert_eq!(finish.flows.len(), 1);
    assert_eq!(finish.flows[0].flow.flow_id, flow_id);
    assert_eq!(finish.flows[0].reason, FlowEndReason::Aborted);
}

#[test]
fn repeated_finish_keeps_original_reason_and_only_reports_flows_once() {
    let mut engine = engine(None);
    let first = engine.inspect(envelope(&HELLO_PACKET, 1)).unwrap();
    let flow_id = first.flow.unwrap().flow.flow_id;

    let finished = engine.finish(EngineEnd::Eof);
    assert_eq!(finished.reason, EngineEnd::Eof);
    assert!(finished.stats.capture_complete);
    assert_eq!(finished.flows.len(), 1);
    assert_eq!(finished.flows[0].flow.flow_id, flow_id);
    assert_eq!(finished.flows[0].reason, FlowEndReason::Eof);
    assert!(engine.inspect(envelope(&HELLO_PACKET, 2)).is_err());

    let repeated = engine.finish(EngineEnd::Stopped);
    assert_eq!(repeated.reason, finished.reason);
    assert_eq!(repeated.stats.packets, finished.stats.packets);
    assert_eq!(
        repeated.stats.incomplete_directions,
        finished.stats.incomplete_directions
    );
    assert!(repeated.stats.capture_complete);
    assert!(repeated.flows.is_empty());
}
