use miniips::flow::{FlowDirection, FlowTable, FlowTableConfig};
use miniips::packet::{ParsedPacket, TcpMetadata, TransportProtocol};
use miniips::reassembly::{
    ByteRange, ReassemblyEnd, ReassemblyError, ReassemblyIssue, ReassemblyIssues, ReassemblyUpdate,
    TcpReassembler, TcpReassemblyConfig,
};

const SYN: u8 = 0x02;
const SYN_ACK: u8 = 0x12;
const ACK: u8 = 0x10;
const DATA: u8 = 0x18;
const FIN_ACK: u8 = 0x11;
const RST: u8 = 0x04;

fn issue_names(issues: ReassemblyIssues) -> Vec<&'static str> {
    issues.iter().map(|issue| issue.as_str()).collect()
}

fn packet(
    sequence_number: u32,
    payload: &[u8],
    flags: u8,
    backward: bool,
    client_port: u16,
) -> ParsedPacket<'_> {
    let client = (0xc0000201, client_port);
    let server = (0xc6336402, 8080);
    let ((src_ip, src_port), (dst_ip, dst_port)) = if backward {
        (server, client)
    } else {
        (client, server)
    };
    ParsedPacket {
        captured_at_us: 0,
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        ip_total_length: u16::try_from(40 + payload.len()).unwrap(),
        ip_header_bytes: 20,
        transport_header_bytes: 20,
        protocol: TransportProtocol::Tcp,
        tcp: Some(TcpMetadata {
            sequence_number,
            acknowledgement_number: 0,
            flags,
        }),
        payload,
    }
}

struct Harness {
    flows: FlowTable,
    assembler: TcpReassembler,
}

impl Harness {
    fn new(config: TcpReassemblyConfig) -> Self {
        Self {
            flows: FlowTable::new(FlowTableConfig::default()).unwrap(),
            assembler: TcpReassembler::new(config).unwrap(),
        }
    }

    fn send(&mut self, seq: u32, payload: &[u8], flags: u8) -> ReassemblyUpdate<'_> {
        self.observe(packet(seq, payload, flags, false, 12345))
    }

    fn observe(&mut self, packet: ParsedPacket<'_>) -> ReassemblyUpdate<'_> {
        let flow = self.flows.observe(&packet, |_| {}).unwrap().unwrap();
        self.assembler.observe(&flow, &packet).unwrap()
    }
}

#[test]
fn growth_preserves_bitmap_gaps_and_first_seen_bytes() {
    let mut h = Harness::new(TcpReassemblyConfig::default());
    h.assembler = h.assembler.with_growing_buffers();
    h.send(99, b"", SYN);
    h.send(100, b"A", DATA);
    assert_eq!(h.assembler.stats().memory_bytes, 1152);
    h.send(1123, b"XYZ", DATA);
    let update = h.send(101, &[b'B'; 1024], DATA);
    assert_eq!(&update.contiguous_prefix[1023..], b"XYZ");
    assert!(update.issues.contains(ReassemblyIssue::OverlapConflict));
    assert_eq!(h.assembler.stats().memory_bytes, 2304);
    h.send(1126, &[b'C'; 4000], DATA);
    assert_eq!(h.assembler.stats().memory_bytes, 9216);
    h.send(5126, b"", RST);
    assert_eq!(h.assembler.stats().memory_bytes, 0);
}

#[test]
fn growth_charges_exact_bitmap_at_budget_boundary() {
    let mut h = Harness::new(TcpReassemblyConfig {
        memory_bytes: 1154,
        ..Default::default()
    });
    h.assembler = h.assembler.with_growing_buffers();
    h.send(100, &[1; 1024], DATA);
    assert_eq!(h.send(1124, b"X", DATA).contiguous_prefix.len(), 1025);
    assert_eq!(h.assembler.stats().memory_bytes, 1154);
    let update = h.send(1125, b"Y", DATA);
    assert!(update.events.contains(ReassemblyIssue::MemoryLimit));
    assert_eq!(update.contiguous_prefix[1024], b'X');
    assert_eq!(h.assembler.stats().rejected, 1);
    h.assembler
        .finish_flow(1, ReassemblyEnd::CaptureEnd, |_| {});
    assert_eq!(h.assembler.stats().memory_bytes, 0);
}

#[test]
fn out_of_order_bytes_are_emitted_once_and_only_first_seen_values_survive() {
    let mut h = Harness::new(TcpReassemblyConfig::default());
    assert!(h.send(99, b"", SYN).payload_range.is_none());
    let mut pending = *b"LLO";
    let update = h.send(102, &pending, DATA);
    assert!(update.contiguous_prefix.is_empty());
    assert_eq!(update.pending_bytes, 3);
    assert_eq!(issue_names(update.events), ["gap_pending"]);
    assert!(update.payload_range.is_none());
    pending.fill(b'Z');

    let update = h.send(100, b"HEXXX!", DATA);
    assert_eq!(update.contiguous_prefix, b"HELLO!");
    assert_eq!(update.newly_contiguous, b"HELLO!");
    assert_eq!(update.pending_bytes, 0);
    assert_eq!(update.payload_range, Some(ByteRange { begin: 0, end: 6 }));
    assert_eq!(
        issue_names(update.events),
        ["gap_filled", "overlap_conflict"]
    );
    assert_eq!(issue_names(update.issues), ["overlap_conflict"]);

    let update = h.send(101, b"ELLO!", DATA);
    assert!(update.newly_contiguous.is_empty());
    assert!(update.events.is_empty());
    assert_eq!(update.payload_range, Some(ByteRange { begin: 1, end: 6 }));
    let update = h.send(101, b"eLLO!", DATA);
    assert_eq!(update.contiguous_prefix, b"HELLO!");
    assert!(update.newly_contiguous.is_empty());
    assert_eq!(h.assembler.stats().bytes_emitted, 6);
    assert_eq!(h.assembler.stats().overlap_conflicts, 2);
}

#[test]
fn gap_fill_reports_only_the_current_segments_visible_range() {
    let mut h = Harness::new(TcpReassemblyConfig::default());
    h.send(99, b"", SYN);
    h.send(104, b"E", DATA);
    h.send(102, b"C", DATA);
    let update = h.send(100, b"AB", DATA);
    assert_eq!(update.newly_contiguous, b"ABC");
    assert_eq!(update.pending_bytes, 1);
    assert_eq!(update.payload_range, Some(ByteRange { begin: 0, end: 2 }));
    let update = h.send(103, b"D", DATA);
    assert_eq!(update.newly_contiguous, b"DE");
    assert_eq!(update.payload_range, Some(ByteRange { begin: 3, end: 4 }));
}

#[test]
fn fills_a_gap_across_bitmap_bytes_at_the_stream_limit() {
    let mut h = Harness::new(TcpReassemblyConfig {
        stream_bytes: 13,
        memory_bytes: 15,
        ..TcpReassemblyConfig::default()
    });
    h.send(99, b"", SYN);
    assert_eq!(h.send(100, b"ABCDEFG", DATA).contiguous_prefix, b"ABCDEFG");

    let update = h.send(108, b"IJKLMN", DATA);
    assert_eq!(update.pending_bytes, 5);
    assert_eq!(issue_names(update.events), ["gap_pending", "depth_limit"]);
    assert_eq!(update.contiguous_prefix, b"ABCDEFG");

    let update = h.send(107, b"H", DATA);
    assert_eq!(update.contiguous_prefix, b"ABCDEFGHIJKLM");
    assert_eq!(update.newly_contiguous, b"HIJKLM");
    assert_eq!(update.pending_bytes, 0);
    assert_eq!(update.payload_range, Some(ByteRange { begin: 7, end: 8 }));
    assert_eq!(issue_names(update.events), ["gap_filled"]);
    assert_eq!(h.assembler.stats().memory_bytes, 15);
}

#[test]
fn directions_keep_independent_sequences_and_ack_does_not_anchor() {
    let mut h = Harness::new(TcpReassemblyConfig::default());
    h.send(1, b"", ACK);
    let update = h.send(99, b"HEL", SYN);
    assert!(update.issues.is_empty());
    assert_eq!(update.contiguous_prefix, b"HEL");
    h.observe(packet(899, b"", SYN_ACK, true, 12345));
    let reply = h.observe(packet(900, b"REPLY", DATA, true, 12345));
    assert_eq!(reply.direction, FlowDirection::Backward);
    assert_eq!(reply.contiguous_prefix, b"REPLY");
    let update = h.send(103, b"LO", DATA);
    assert_eq!(update.contiguous_prefix, b"HELLO");
    assert_eq!(update.newly_contiguous, b"LO");
}

#[test]
fn visible_ranges_are_clipped_to_anchor_depth_and_fin_boundary() {
    let mut h = Harness::new(TcpReassemblyConfig {
        stream_bytes: 4,
        ..TcpReassemblyConfig::default()
    });
    h.send(100, b"AB", DATA);
    let update = h.send(99, b"XABCDZ", DATA);
    assert_eq!(update.contiguous_prefix, b"ABCD");
    assert_eq!(update.newly_contiguous, b"CD");
    assert_eq!(update.payload_range, Some(ByteRange { begin: 0, end: 4 }));
    assert_eq!(
        issue_names(update.issues),
        ["midstream", "before_anchor", "depth_limit"]
    );
    assert!(h.send(104, b"", FIN_ACK).closed);
    let update = h.send(102, b"CDZ", DATA);
    assert_eq!(update.payload_range, Some(ByteRange { begin: 2, end: 4 }));
    assert_eq!(
        issue_names(update.events),
        ["depth_limit", "invalid_segment"]
    );
}

#[test]
fn sequence_wraps_and_rejects_half_space_start_or_end() {
    let mut h = Harness::new(TcpReassemblyConfig::default());
    h.send(u32::MAX - 2, b"", SYN);
    h.send(1, b"LO", DATA);
    assert_eq!(
        h.send(u32::MAX - 1, b"HEL", DATA).contiguous_prefix,
        b"HELLO"
    );
    let update = h.send(u32::MAX, b"ELL", DATA);
    assert_eq!(update.payload_range, Some(ByteRange { begin: 1, end: 4 }));
    assert!(update.newly_contiguous.is_empty());

    let mut h = Harness::new(TcpReassemblyConfig::default());
    h.send(u32::MAX, b"", SYN);
    for (seq, data) in [(0x8000_0000, &b"X"[..]), (0x7fff_ffff, &b"XY"[..])] {
        let update = h.send(seq, data, FIN_ACK);
        assert_eq!(issue_names(update.events), ["sequence_ambiguous"]);
        assert!(!update.fin_seen);
        assert!(update.payload_range.is_none());
        assert_eq!(h.assembler.stats().memory_bytes, 0);
    }
    assert!(h.send(0, b"", FIN_ACK).closed);
}

#[test]
fn fin_requires_its_prefix_and_rejects_a_boundary_before_retained_bytes() {
    let mut h = Harness::new(TcpReassemblyConfig::default());
    h.send(99, b"", SYN);
    h.send(103, b"LO", DATA);
    let update = h.send(100, b"Z", FIN_ACK);
    assert!(!update.fin_seen);
    assert!(update.payload_range.is_none());
    assert_eq!(issue_names(update.events), ["invalid_segment"]);
    let update = h.send(105, b"", FIN_ACK);
    assert!(update.fin_seen);
    assert!(!update.closed);
    let update = h.send(100, b"HEL", DATA);
    assert!(update.closed);
    assert_eq!(update.newly_contiguous, b"HELLO");
    assert!(!h.observe(packet(500, b"R", DATA, true, 12345)).closed);
    assert!(h.send(105, b"", FIN_ACK).events.is_empty());
}

#[test]
fn reset_releases_both_directions_and_retains_only_historical_gaps() {
    let mut h = Harness::new(TcpReassemblyConfig::default());
    h.send(99, b"", SYN);
    h.send(101, b"B", DATA);
    h.observe(packet(500, b"REPLY", FIN_ACK, true, 12345));
    let memory = h.assembler.stats().memory_bytes;
    let invalid = h.send(101, b"", SYN | RST);
    assert_eq!(invalid.pending_bytes, 1);
    assert_eq!(issue_names(invalid.events), ["invalid_segment"]);
    assert_eq!(h.assembler.stats().memory_bytes, memory);
    let update = h.send(102, b"", RST);
    assert_eq!(update.pending_bytes, 0);
    assert_eq!(
        issue_names(update.issues),
        ["gap", "invalid_segment", "reset"]
    );
    assert_eq!(h.assembler.stats().memory_bytes, 0);
    let update = h.observe(packet(506, b"X", DATA, true, 12345));
    assert!(update.fin_seen);
    assert!(!update.closed);
    assert!(update.contiguous_prefix.is_empty());
    assert_eq!(issue_names(update.issues), ["midstream", "reset"]);
}

#[test]
fn reused_syn_disables_only_its_direction() {
    let mut h = Harness::new(TcpReassemblyConfig::default());
    h.send(99, b"", SYN);
    h.send(100, b"HEL", DATA);
    assert!(h.send(99, b"", SYN).events.is_empty());
    assert_eq!(h.send(103, b"LO", DATA).contiguous_prefix, b"HELLO");
    let update = h.send(500, b"", SYN);
    assert_eq!(issue_names(update.events), ["session_reuse"]);
    let update = h.send(105, b"X", DATA);
    assert_eq!(update.contiguous_prefix, b"HELLO");
    assert!(update.payload_range.is_none());
    assert_eq!(
        h.observe(packet(500, b"REPLY", DATA, true, 12345))
            .contiguous_prefix,
        b"REPLY"
    );
}

#[test]
fn memory_budget_includes_bitmap_and_a_rejected_direction_stays_disabled() {
    let mut h = Harness::new(TcpReassemblyConfig {
        stream_bytes: 9,
        memory_bytes: 11,
        ..TcpReassemblyConfig::default()
    });
    h.send(99, b"", SYN);
    assert_eq!(h.assembler.stats().memory_bytes, 0);
    let update = h.send(100, b"123456789", DATA);
    assert_eq!(update.contiguous_prefix, b"123456789");
    assert!(update.issues.is_empty());
    assert_eq!(h.assembler.stats().memory_bytes, 11);
    let update = h.observe(packet(500, b"B", DATA, false, 12346));
    assert_eq!(issue_names(update.events), ["midstream", "memory_limit"]);
    assert!(update.payload_range.is_none());
    h.assembler
        .finish_flow(1, ReassemblyEnd::IdleTimeout, |_| {});
    assert_eq!(h.assembler.stats().memory_bytes, 0);
    let update = h.observe(packet(501, b"C", DATA, false, 12346));
    assert!(update.events.is_empty());
    assert!(update.payload_range.is_none());
    assert_eq!(
        h.observe(packet(1, b"D", DATA, false, 12347))
            .contiguous_prefix,
        b"D"
    );
    assert_eq!(h.assembler.stats().peak_memory_bytes, 11);
    assert_eq!(h.assembler.stats().rejected, 1);
}

#[test]
fn rejected_and_finished_ids_cannot_restart_after_capacity_is_released() {
    let mut h = Harness::new(TcpReassemblyConfig {
        max_flows: 1,
        ..TcpReassemblyConfig::default()
    });
    h.send(99, b"", SYN);
    let rejected = h.observe(packet(499, b"", SYN, false, 12346));
    assert_eq!(issue_names(rejected.events), ["capacity_limit"]);
    h.assembler
        .finish_flow(1, ReassemblyEnd::IdleTimeout, |_| {});
    for client_port in [12345, 12346] {
        let rejected = h.observe(packet(500, b"LATE", DATA, false, client_port));
        assert_eq!(issue_names(rejected.issues), ["capacity_limit"]);
        assert!(rejected.payload_range.is_none());
    }
    assert_eq!(h.assembler.stats().rejected, 3);
    assert_eq!(h.assembler.stats().active_flows, 0);
}

#[test]
fn finalization_emits_seen_directions_in_order_and_releases_memory() {
    let mut h = Harness::new(TcpReassemblyConfig::default());
    h.send(99, b"", SYN);
    h.send(103, b"LO", DATA);
    h.observe(packet(500, b"REPLY", FIN_ACK, true, 12345));
    let mut directions = Vec::new();
    h.assembler
        .finish_flow(1, ReassemblyEnd::CaptureEnd, |update| {
            directions.push(update.direction);
            assert!(update.events.is_empty());
            assert!(update.newly_contiguous.is_empty());
            assert!(update.payload_range.is_none());
            assert_eq!(update.end, Some(ReassemblyEnd::CaptureEnd));
            if update.direction == FlowDirection::Forward {
                assert_eq!(update.pending_bytes, 2);
                assert!(!update.closed);
                assert_eq!(
                    issue_names(update.issues),
                    ["gap_pending", "gap", "capture_end"]
                );
            } else {
                assert_eq!(update.contiguous_prefix, b"REPLY");
                assert!(update.closed);
                assert_eq!(issue_names(update.issues), ["midstream"]);
            }
        });
    assert_eq!(
        directions,
        [FlowDirection::Forward, FlowDirection::Backward]
    );
    assert_eq!(h.assembler.stats().memory_bytes, 0);
    assert_eq!(h.assembler.stats().active_flows, 0);
    h.assembler
        .finish_flow(1, ReassemblyEnd::CaptureEnd, |_| panic!("already finished"));

    h.observe(packet(500, b"REPLY", DATA, true, 12346));
    directions.clear();
    h.assembler
        .finish_flow(2, ReassemblyEnd::CaptureEnd, |update| {
            directions.push(update.direction);
        });
    assert_eq!(directions, [FlowDirection::Forward]);
}

#[test]
fn a_panicking_finish_sink_releases_state_and_memory() {
    let mut h = Harness::new(TcpReassemblyConfig::default());
    h.send(100, b"HELLO", DATA);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        h.assembler
            .finish_flow(1, ReassemblyEnd::IdleTimeout, |update| {
                assert_eq!(issue_names(update.issues), ["midstream", "idle_timeout"]);
                panic!("sink stopped");
            });
    }));
    assert_eq!(
        *result.unwrap_err().downcast::<&str>().unwrap(),
        "sink stopped"
    );
    assert_eq!(h.assembler.stats().active_flows, 0);
    assert_eq!(h.assembler.stats().memory_bytes, 0);
}

#[test]
fn invalid_config_and_inconsistent_packet_are_rejected_without_mutation() {
    let default = TcpReassemblyConfig::default();
    for config in [
        TcpReassemblyConfig {
            stream_bytes: 0,
            ..default
        },
        TcpReassemblyConfig {
            stream_bytes: 0x8000_0000,
            ..default
        },
        TcpReassemblyConfig {
            memory_bytes: 0,
            ..default
        },
        TcpReassemblyConfig {
            max_flows: 0,
            ..default
        },
    ] {
        assert!(matches!(
            TcpReassembler::new(config),
            Err(ReassemblyError::InvalidConfig)
        ));
    }

    let mut h = Harness::new(default);
    let mut packet = packet(99, b"HELLO", SYN, false, 12345);
    let flow = h.flows.observe(&packet, |_| {}).unwrap().unwrap();
    packet.ip_total_length = 40;
    assert!(matches!(
        h.assembler.observe(&flow, &packet),
        Err(ReassemblyError::InvalidObservation)
    ));

    packet.ip_header_bytes = usize::MAX;
    assert!(matches!(
        h.assembler.observe(&flow, &packet),
        Err(ReassemblyError::InvalidObservation)
    ));
    assert_eq!(h.assembler.stats().active_flows, 0);
    assert_eq!(h.assembler.stats().memory_bytes, 0);
}
