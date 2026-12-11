use miniips::flow::{
    FlowDirection, FlowEndpoint, FlowError, FlowObservation, FlowSnapshot, FlowTable,
    FlowTableConfig, FlowTableStats, TcpFlowState, make_flow_key,
};
use miniips::packet::{ParsedPacket, TcpMetadata, TransportProtocol};

fn tcp_metadata(flags: u8) -> TcpMetadata {
    TcpMetadata {
        sequence_number: 0,
        acknowledgement_number: 0,
        flags,
    }
}

fn tcp(captured_at_us: i64, flags: u8) -> ParsedPacket<'static> {
    ParsedPacket {
        captured_at_us,
        src_ip: 0xc000_0201,
        dst_ip: 0xc633_6402,
        src_port: 12_345,
        dst_port: 8080,
        ip_total_length: 40,
        ip_header_bytes: 20,
        transport_header_bytes: 20,
        protocol: TransportProtocol::Tcp,
        tcp: Some(tcp_metadata(flags)),
        payload: &[],
    }
}

fn udp(captured_at_us: i64) -> ParsedPacket<'static> {
    ParsedPacket {
        protocol: TransportProtocol::Udp,
        ip_total_length: 28,
        transport_header_bytes: 8,
        tcp: None,
        ..tcp(captured_at_us, 0)
    }
}

fn reversed(mut packet: ParsedPacket<'_>) -> ParsedPacket<'_> {
    std::mem::swap(&mut packet.src_ip, &mut packet.dst_ip);
    std::mem::swap(&mut packet.src_port, &mut packet.dst_port);
    packet
}

fn table(max_entries: usize, idle_timeout_us: i64) -> FlowTable {
    FlowTable::new(FlowTableConfig {
        max_entries,
        idle_timeout_us,
    })
    .unwrap()
}

fn observe(table: &mut FlowTable, packet: ParsedPacket<'_>) -> FlowObservation {
    table.observe(&packet, |_| {}).unwrap().unwrap()
}

#[test]
fn key_orders_addresses_then_ports_and_keeps_protocol() {
    let packet = tcp(0, 0);
    let key = make_flow_key(&packet);
    assert_eq!(
        key.low,
        FlowEndpoint {
            ip: 0xc000_0201,
            port: 12_345,
        }
    );
    assert_eq!(
        key.high,
        FlowEndpoint {
            ip: 0xc633_6402,
            port: 8080,
        }
    );
    assert_eq!(key, make_flow_key(&reversed(packet)));
    assert_ne!(key, make_flow_key(&udp(0)));
    let packet = ParsedPacket {
        dst_ip: 0xc000_0201,
        ..tcp(0, 0)
    };
    let key = make_flow_key(&packet);
    assert_eq!((key.low.port, key.high.port), (8080, 12_345));
    assert_eq!(key, make_flow_key(&reversed(packet)));
}

#[test]
fn reverse_traffic_shares_id_with_direction_defined_by_first_packet() {
    let mut flows = table(8, 120_000_000);
    let first = observe(&mut flows, reversed(tcp(10, 0)));
    let reply = observe(
        &mut flows,
        ParsedPacket {
            ip_total_length: 60,
            payload: &[0; 20],
            ..tcp(30, 0)
        },
    );
    assert!(first.created);
    assert!(!reply.created);
    assert_eq!(first.direction, FlowDirection::Forward);
    assert_eq!(reply.direction, FlowDirection::Backward);
    assert_eq!(first.direction.as_str(), "fwd");
    assert_eq!(reply.direction.as_str(), "bwd");
    assert_eq!(first.flow.flow_id, 1);
    assert_eq!(reply.flow.flow_id, 1);
    assert_eq!(reply.flow.first_source, reply.flow.key.high);
    assert_eq!((reply.flow.fwd.packets, reply.flow.bwd.packets), (1, 1));
    assert_eq!((reply.flow.fwd.bytes, reply.flow.bwd.bytes), (40, 60));
    assert_eq!(first.flow.bwd.packets, 0);
}

#[test]
fn identical_endpoints_are_always_forward() {
    let mut flows = table(8, 1000);
    let self_packet = |time| ParsedPacket {
        dst_ip: 0xc000_0201,
        dst_port: 12_345,
        ..tcp(time, 0)
    };
    observe(&mut flows, self_packet(0));
    let next = observe(&mut flows, self_packet(1));
    assert_eq!(next.direction, FlowDirection::Forward);
    assert_eq!((next.flow.fwd.packets, next.flow.bwd.packets), (2, 0));
}

#[test]
fn out_of_order_packets_count_as_zero_iat_without_rewinding_direction() {
    let mut flows = table(8, 1000);
    for time in [10, 15, 5, 20] {
        observe(&mut flows, tcp(time, 0));
    }
    observe(&mut flows, reversed(tcp(30, 0)));
    let result = observe(&mut flows, reversed(tcp(35, 0))).flow;
    assert_eq!((result.first_seen_us, result.last_seen_us), (5, 35));
    assert_eq!(
        (result.fwd.last_seen_us, result.bwd.last_seen_us),
        (Some(20), Some(35))
    );
    assert_eq!((result.fwd.iat_sum_us, result.fwd.iat_samples), (10, 3));
    assert_eq!((result.bwd.iat_sum_us, result.bwd.iat_samples), (5, 1));
}

#[test]
fn tcp_handshake_requires_opposite_syn_ack_then_initiator_ack() {
    use TcpFlowState::{Established, Observed, SynSeen};

    let mut flows = table(8, 1000);
    for (time, packet, state) in [
        (0, tcp(0, 0x10), Observed),
        (1, tcp(1, 0x02), SynSeen),
        (2, tcp(2, 0x12), SynSeen),
        (3, tcp(3, 0x10), SynSeen),
        (4, reversed(tcp(4, 0x12)), SynSeen),
        (5, reversed(tcp(5, 0x10)), SynSeen),
        (6, tcp(6, 0x10), Established),
    ] {
        let result = observe(&mut flows, packet).flow;
        assert_eq!(result.tcp_state, Some(state), "packet at {time}");
    }
}

#[test]
fn tcp_fin_and_reset_states_and_flag_counts_follow_each_direction() {
    use TcpFlowState::{Closed, Closing, Established, Reset, SynSeen};

    let mut flows = table(8, 1000);
    let packets = [
        (tcp(0, 0x02), SynSeen),
        (reversed(tcp(1, 0x12)), SynSeen),
        (tcp(2, 0x18), Established),
        (tcp(3, 0x11), Closing),
        (tcp(4, 0x11), Closing),
        (reversed(tcp(5, 0x11)), Closed),
        (tcp(6, 0x02), Closed),
        (reversed(tcp(7, 0x14)), Reset),
        (tcp(8, 0x11), Reset),
    ];
    for (packet, state) in packets {
        let flow = observe(&mut flows, packet).flow;
        assert_eq!(flow.tcp_state, Some(state));
    }
    let snapshot = flows.find(&make_flow_key(&tcp(0, 0))).unwrap();
    assert_eq!(
        (
            snapshot.fwd.syn_count,
            snapshot.fwd.ack_count,
            snapshot.fwd.fin_count,
            snapshot.fwd.rst_count,
            snapshot.fwd.psh_count,
        ),
        (2, 4, 3, 0, 1)
    );
    assert_eq!(
        (
            snapshot.bwd.syn_count,
            snapshot.bwd.ack_count,
            snapshot.bwd.fin_count,
            snapshot.bwd.rst_count,
            snapshot.bwd.psh_count,
        ),
        (1, 3, 1, 1, 0)
    );
}

#[test]
fn udp_has_no_tcp_state_or_flags() {
    let mut flows = table(8, 1000);
    observe(&mut flows, udp(0));
    let flow = observe(&mut flows, reversed(udp(1))).flow;
    assert_eq!(flow.tcp_state, None);
    assert_eq!((flow.fwd.bytes, flow.bwd.bytes), (28, 28));
    assert_eq!(flow.fwd.syn_count, 0);
    assert_eq!(flow.bwd.ack_count, 0);
}

#[test]
fn reverse_activity_renews_expiry_and_boundary_starts_new_flow() {
    let mut flows = table(8, 100);
    let first = observe(&mut flows, tcp(10, 0));
    let reply = observe(&mut flows, reversed(tcp(90, 0)));
    assert_eq!(first.flow.flow_id, reply.flow.flow_id);
    assert_eq!(flows.expire(189, |_| unreachable!()).unwrap(), 0);
    let mut expired = Vec::new();
    let next = flows
        .observe(&tcp(190, 0), |flow| expired.push(*flow))
        .unwrap()
        .unwrap();
    assert_eq!(expired, [reply.flow]);
    assert!(next.created);
    assert_eq!(next.flow.flow_id, 2);
    assert_eq!(next.flow.fwd.packets, 1);
    assert_eq!(first.flow.fwd.packets, 1);
    assert_eq!(flows.stats().expired, 1);
    let mut visited = Vec::new();
    flows.visit(|flow| visited.push(*flow));
    assert_eq!(visited, [next.flow]);
}

#[test]
fn backward_clock_cannot_delay_expiry_and_late_flow_starts_at_watermark() {
    let mut flows = table(4, 10);
    observe(&mut flows, tcp(100, 0));
    observe(&mut flows, udp(105));
    assert_eq!(flows.expire(104, |_| unreachable!()).unwrap(), 0);
    assert_eq!(
        flows
            .expire(110, |flow| assert_eq!(flow.flow_id, 1))
            .unwrap(),
        1
    );
    let late = observe(&mut flows, tcp(90, 0));
    assert_eq!((late.flow.flow_id, late.flow.first_seen_us), (3, 90));
    assert_eq!(flows.expire(114, |_| unreachable!()).unwrap(), 0);
    assert_eq!(
        flows
            .expire(115, |flow| assert_eq!(flow.flow_id, 2))
            .unwrap(),
        1
    );
    assert_eq!(
        flows
            .expire(120, |flow| assert_eq!(flow.flow_id, 3))
            .unwrap(),
        1
    );
    assert_eq!(flows.stats().active, 0);
    assert!(flows.find(&make_flow_key(&tcp(0, 0))).is_none());
}

#[test]
fn renewing_the_oldest_flow_keeps_it_live_when_the_next_flow_expires() {
    let mut flows = table(3, 10);
    let first = observe(&mut flows, tcp(0, 0)).flow;
    let second = observe(&mut flows, udp(1)).flow;
    observe(&mut flows, reversed(tcp(3, 0)));

    let mut expired = Vec::new();
    assert_eq!(flows.expire(11, |flow| expired.push(flow.flow_id)), Ok(1));
    assert_eq!(expired, [second.flow_id]);
    assert_eq!(flows.find(&first.key).unwrap().bwd.packets, 1);
    assert_eq!(flows.expire(12, |_| unreachable!()), Ok(0));
    assert_eq!(flows.expire(13, |flow| expired.push(flow.flow_id)), Ok(1));
    assert_eq!(expired, [second.flow_id, first.flow_id]);
}

#[test]
fn capacity_rejects_new_keys_and_releases_slots_after_expiry() {
    let mut flows = table(1, 10);
    observe(&mut flows, tcp(0, 0));
    assert_eq!(flows.observe(&udp(1), |_| unreachable!()).unwrap(), None);
    let reply = observe(&mut flows, reversed(tcp(2, 0)));
    assert_eq!(reply.flow.flow_id, 1);
    assert_eq!(reply.flow.bwd.packets, 1);
    let next = observe(&mut flows, udp(12));
    assert_eq!(next.flow.flow_id, 2);
    assert_eq!(
        flows.stats(),
        FlowTableStats {
            created: 2,
            expired: 1,
            rejected: 1,
            active: 1,
        }
    );
}

#[test]
fn invalid_inputs_leave_flow_data_and_watermark_unchanged() {
    for (capacity, timeout) in [(0, 120), (1, 0), (1, -1)] {
        assert!(matches!(
            FlowTable::new(FlowTableConfig {
                max_entries: capacity,
                idle_timeout_us: timeout,
            }),
            Err(FlowError::InvalidConfiguration)
        ));
    }

    let mut flows = table(8, 100);
    observe(&mut flows, tcp(0, 0));
    let invalid = [
        tcp(-1, 0),
        ParsedPacket {
            tcp: None,
            ..tcp(200, 0)
        },
        ParsedPacket {
            tcp: Some(tcp_metadata(0)),
            ..udp(200)
        },
        ParsedPacket {
            ip_total_length: 39,
            ..tcp(200, 0)
        },
        ParsedPacket {
            ip_total_length: 27,
            ..udp(200)
        },
    ];
    for packet in invalid {
        assert_eq!(
            flows.observe(&packet, |_| unreachable!()),
            Err(FlowError::InvalidPacket)
        );
    }
    assert_eq!(
        flows.expire(-1, |_| unreachable!()),
        Err(FlowError::InvalidExpirationTime)
    );
    let next = observe(&mut flows, tcp(1, 0));
    assert_eq!(next.flow.flow_id, 1);
    assert_eq!(next.flow.fwd.packets, 2);
    assert_eq!(flows.stats().expired, 0);
    assert_eq!(flows.stats().created, 1);
}

#[test]
fn extreme_timestamps_keep_expiration_and_iat_arithmetic_in_range() {
    let mut flows = table(1, i64::MAX);
    observe(&mut flows, tcp(0, 0));
    assert_eq!(flows.expire(i64::MAX - 1, |_| unreachable!()).unwrap(), 0);
    let forward = observe(&mut flows, tcp(i64::MAX - 1, 0)).flow;
    assert_eq!(forward.fwd.iat_sum_us, i64::MAX as u64 - 1);
    let forward = observe(&mut flows, tcp(i64::MAX, 0)).flow;
    assert_eq!(forward.fwd.iat_sum_us, i64::MAX as u64);
    assert_eq!(forward.fwd.iat_samples, 2);
    assert_eq!(flows.expire(0, |_| unreachable!()).unwrap(), 0);

    let mut idle = table(1, i64::MAX);
    observe(&mut idle, tcp(0, 0));
    assert_eq!(idle.expire(i64::MAX, |_| {}).unwrap(), 1);
    assert_eq!(observe(&mut idle, tcp(i64::MAX, 0)).flow.flow_id, 2);
}

#[derive(Debug, Eq, PartialEq)]
enum CallbackError {
    Flow(FlowError),
    Output,
}

impl From<FlowError> for CallbackError {
    fn from(error: FlowError) -> Self {
        Self::Flow(error)
    }
}

#[test]
fn failed_expiration_callback_leaves_failed_flow_available_to_retry() {
    let mut flows = table(4, 10);
    observe(&mut flows, tcp(0, 0));
    observe(&mut flows, udp(0));
    observe(
        &mut flows,
        ParsedPacket {
            dst_port: 8081,
            ..tcp(0, 0)
        },
    );

    let mut notified: Vec<FlowSnapshot> = Vec::new();
    let result = flows.try_observe(&tcp(10, 0), |flow| {
        notified.push(*flow);
        if notified.len() == 2 {
            return Err(CallbackError::Output);
        }
        Ok(())
    });
    assert_eq!(result, Err(CallbackError::Output));
    assert_eq!(notified.len(), 2);
    assert!(flows.find(&notified[0].key).is_none());
    assert!(flows.find(&notified[1].key).is_some());
    assert_eq!(flows.stats().expired, 1);
    assert_eq!(flows.stats().active, 2);
    assert_eq!(flows.stats().created, 3);
    assert_eq!(flows.expire(0, |_| {}).unwrap(), 2);
    assert_eq!(flows.stats().active, 0);
}
