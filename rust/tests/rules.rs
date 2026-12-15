use miniips::flow::{FlowDirection, FlowTable, FlowTableConfig};
use miniips::packet::{ParsedPacket, TcpMetadata, TransportProtocol};
use miniips::reassembly::{ByteRange, TcpReassembler, TcpReassemblyConfig};
use miniips::rules::{
    DetectionAction, DetectionDecision, DetectionError, RuleAction, RuleEngine, RuleEngineConfig,
    RuleSet,
};
use serde_json::{Value, json};

fn rule(sid: u32, action: &str, scope: &str, content: &str) -> Value {
    json!({
        "sid": sid,
        "enabled": true,
        "priority": 100,
        "action": action,
        "protocol": "tcp",
        "scope": scope,
        "content": content,
        "message": "Example rule"
    })
}

fn document(rules: &[Value]) -> Vec<u8> {
    serde_json::to_vec(&json!({ "rules": rules })).unwrap()
}

fn packet(sequence: u32, flags: u8, payload: &[u8], reverse: bool) -> ParsedPacket<'_> {
    let client = (0xc0000201, 42000);
    let server = (0xc6336402, 8080);
    let ((src_ip, src_port), (dst_ip, dst_port)) = if reverse {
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
            sequence_number: sequence,
            acknowledgement_number: 0,
            flags,
        }),
        payload,
    }
}

struct Harness {
    table: FlowTable,
    reassembly: TcpReassembler,
    rules: RuleEngine,
}

impl Harness {
    fn new(rules: &[Value], state_bytes: usize) -> Self {
        Self {
            table: FlowTable::new(FlowTableConfig::default()).unwrap(),
            reassembly: TcpReassembler::new(TcpReassemblyConfig::default()).unwrap(),
            rules: RuleEngine::new(
                RuleSet::parse(&document(rules)).unwrap(),
                RuleEngineConfig {
                    state_bytes,
                    ..RuleEngineConfig::default()
                },
            )
            .unwrap(),
        }
    }

    fn inspect(&mut self, packet: ParsedPacket<'_>) -> Result<DetectionDecision, DetectionError> {
        let flow = self.table.observe(&packet, |_| {}).unwrap().unwrap();
        let stream = self.reassembly.observe(&flow, &packet).unwrap();
        self.rules.evaluate(&packet, Some(&flow), Some(&stream))
    }
}

#[test]
fn load_rule_document_checks_source_limits_before_schema() {
    const INVALID_JSON: &str = "Invalid JSON syntax, type, encoding or numeric range.";
    for (source, expected) in [
        (
            &b"{\"rules\":[],\"ru\\u006ces\":[]}"[..],
            "Duplicate JSON object key.",
        ),
        (&b"{\"rules\":[]}\0"[..], "Unexpected NUL in JSON source."),
        (&b"[[[[[[[[[0]]]]]]]]]"[..], "JSON nesting exceeds depth 8."),
        (&b"[[[[[[[[[x]]]]]]]]]"[..], INVALID_JSON),
        (&b"{\"rules\":[]} false"[..], INVALID_JSON),
        (&b"{\"rules\":[\"\xff\"]}"[..], INVALID_JSON),
        (
            &b"{\"rules\":[],\"extra\":1}"[..],
            "Expected one rules array with at most 1024 entries.",
        ),
    ] {
        assert_eq!(RuleSet::parse(source).unwrap_err().to_string(), expected);
    }
    assert_eq!(
        RuleSet::parse(&vec![b' '; 1_048_577])
            .unwrap_err()
            .to_string(),
        "Rule file exceeds 1 MiB."
    );
    assert!(RuleSet::parse(b"\xef\xbb\xbf{\"rules\":[]}").is_ok());
}

#[test]
fn accepts_signed_zero_integer_but_rejects_negative_zero_float() {
    let text = String::from_utf8(document(&[rule(1, "alert", "packet", "-0")])).unwrap();
    let integer = text.replace("\"priority\":100", "\"priority\":-0");
    let mut engine = RuleEngine::new(
        RuleSet::parse(integer.as_bytes()).unwrap(),
        RuleEngineConfig::default(),
    )
    .unwrap();
    let decision = engine
        .evaluate(&packet(1, 0x18, b"-0", false), None, None)
        .unwrap();
    assert_eq!(decision.matches.len(), 1);
    for representation in ["-0.0", "-0e0", "1e-0"] {
        let decimal = text.replace(
            "\"priority\":100",
            &format!("\"priority\":{representation}"),
        );
        assert_eq!(
            RuleSet::parse(decimal.as_bytes()).unwrap_err().to_string(),
            "Rule index 0: priority must be an integer in range."
        );
    }
}

#[test]
fn rule_fields_keep_integer_bounds_and_report_the_first_invalid_field() {
    let mut input = rule(u32::MAX, "alert", "packet", "A");
    input["priority"] = i32::MIN.into();
    input["src_port"] = 0.into();
    input["dst_port"] = u16::MAX.into();
    let parse = |item: &Value| RuleSet::parse(&document(std::slice::from_ref(item)));
    assert!(parse(&input).is_ok());

    // Add invalid fields in reverse validation order. A missing port is valid, null is not.
    for (key, value) in [
        ("dst_port", Value::Null),
        ("src_port", json!(65536)),
        ("priority", json!(2147483648_i64)),
        ("sid", json!(0)),
    ] {
        input[key] = value;
        let expected = format!("Rule index 0: {key} must be an integer in range.");
        assert_eq!(parse(&input).unwrap_err().to_string(), expected);
    }
}

#[test]
fn validates_fields_on_disabled_rules_and_rejects_duplicate_sid() {
    let mut candidate = rule(1, "drop", "stream", "HELLO");
    candidate["enabled"] = false.into();
    candidate["content"] = "비 ASCII".into();
    assert_eq!(
        RuleSet::parse(&document(&[candidate.clone()]))
            .unwrap_err()
            .to_string(),
        "Rule index 0: content must contain printable ASCII only."
    );
    candidate["content"] = "HELLO".into();
    assert_eq!(
        RuleSet::parse(&document(&[candidate.clone(), candidate.clone()]))
            .unwrap_err()
            .to_string(),
        "Rule index 1: Duplicate sid."
    );
    candidate["priority"] = 1.0.into();
    assert_eq!(
        RuleSet::parse(&document(&[candidate]))
            .unwrap_err()
            .to_string(),
        "Rule index 0: priority must be an integer in range."
    );
}

#[test]
fn rules_use_priority_then_sid_until_first_terminal_action() {
    let drop = rule(1, "drop", "packet", "HELLO");
    let mut pass = rule(4, "pass", "packet", "HELLO");
    pass["priority"] = (-1).into();
    let mut alert = rule(3, "alert", "packet", "HELLO");
    alert["priority"] = (-1).into();
    let mut disabled = rule(2, "drop", "packet", "HELLO");
    disabled["priority"] = (-2).into();
    disabled["enabled"] = false.into();
    let mut h = Harness::new(&[pass, drop, alert, disabled], 8);
    let decision = h.inspect(packet(100, 0x18, b"HELLO", false)).unwrap();
    assert_eq!(decision.action, DetectionAction::Allow);
    assert_eq!(decision.terminal_sid, Some(4));
    assert_eq!(
        decision
            .matches
            .iter()
            .map(|m| (m.sid, m.action))
            .collect::<Vec<_>>(),
        vec![(3, RuleAction::Alert), (4, RuleAction::Pass)]
    );
    assert!(!decision.stream_evaluated);
    assert_eq!(h.rules.stats().state_bytes, 0);
}

#[test]
fn packet_scope_uses_current_direction_and_accepts_udp_without_flow() {
    let mut candidate = rule(1, "drop", "packet", "HELLO");
    candidate["protocol"] = "any".into();
    candidate["src_port"] = 42000.into();
    let mut h = Harness::new(&[candidate], 8);
    let mut udp = packet(100, 0x18, b"\0HELLO\xff", false);
    udp.ip_total_length -= 12;
    udp.transport_header_bytes = 8;
    udp.protocol = TransportProtocol::Udp;
    udp.tcp = None;
    let d = h.rules.evaluate(&udp, None, None).unwrap();
    assert_eq!(d.action, DetectionAction::Drop);
    assert_eq!(d.matches[0].end_offset, 6);
    let d = h.inspect(packet(100, 0x18, b"HELLO", true)).unwrap();
    assert_eq!(d.action, DetectionAction::Allow);
    assert!(d.matches.is_empty());
}

#[test]
fn stream_retransmission_suppresses_duplicate_event_but_preserves_drop() {
    let mut h = Harness::new(&[rule(1, "drop", "stream", "HELLO")], 8);
    h.inspect(packet(99, 0x02, b"", false)).unwrap();
    assert_eq!(
        h.inspect(packet(103, 0x18, b"LO", false)).unwrap().action,
        DetectionAction::Allow
    );
    let first = h.inspect(packet(100, 0x18, b"HEL", false)).unwrap();
    assert_eq!(first.action, DetectionAction::Drop);
    assert_eq!(first.matches[0].end_offset, 5);
    let duplicate = h.inspect(packet(103, 0x18, b"LO", false)).unwrap();
    assert!(duplicate.matches.is_empty());
    assert_eq!(duplicate.terminal_sid, Some(1));
    assert_eq!(duplicate.suppressed, 1);
    assert_eq!(duplicate.action, DetectionAction::Drop);
    let unrelated = h.inspect(packet(105, 0x18, b"OTHER", false)).unwrap();
    assert_eq!(unrelated.action, DetectionAction::Allow);
    assert_eq!(h.rules.stats().drops, 2);
}

#[test]
fn retransmitted_byte_between_matches_does_not_trigger_stream_drop() {
    let mut h = Harness::new(&[rule(1, "drop", "stream", "ABA")], 8);
    let first = h.inspect(packet(100, 0x18, b"ABAxABA", false)).unwrap();
    assert_eq!(first.matches[0].end_offset, 7);

    let middle = h.inspect(packet(103, 0x18, b"x", false)).unwrap();
    assert_eq!(middle.action, DetectionAction::Allow);
    assert!(middle.matches.is_empty());
    assert_eq!(middle.suppressed, 0);
}

#[test]
fn stream_reports_last_overlapping_match_in_related_window() {
    let mut h = Harness::new(&[rule(1, "alert", "stream", "ABA")], 8);
    let first = h.inspect(packet(1, 0x18, b"ABABA", false)).unwrap();
    assert_eq!(first.matches[0].end_offset, 5);
    let duplicate = h.inspect(packet(1, 0x18, b"ABA", false)).unwrap();
    assert_eq!(duplicate.suppressed, 1);
    let next = h.inspect(packet(6, 0x18, b"BA", false)).unwrap();
    assert_eq!(next.matches[0].end_offset, 7);
}

#[test]
fn enforces_watermark_budget_per_direction_and_releases_with_flow() {
    let mut h = Harness::new(&[rule(1, "alert", "stream", "HELLO")], 8);
    let decision = h.inspect(packet(1, 0x18, b"OTHER", false)).unwrap();
    assert!(decision.matches.is_empty());
    assert_eq!(h.rules.stats().state_bytes, 0);
    h.inspect(packet(6, 0x18, b"HELLO", false)).unwrap();
    assert_eq!(h.rules.stats().state_bytes, 8);
    let error = h.inspect(packet(1, 0x18, b"HELLO", true)).unwrap_err();
    assert!(error.is_state_limit());
    assert_eq!(
        error.to_string(),
        "Stream rule watermark memory limit exceeded."
    );
    assert_eq!(h.rules.stats().packets_evaluated, 2);
    h.rules.forget_flow(1);
    assert_eq!(h.rules.stats().state_bytes, 0);
    assert_eq!(h.rules.stats().active_flows, 0);
    assert_eq!(h.rules.stats().peak_state_bytes, 8);
    let stale = h.inspect(packet(6, 0x18, b"HELLO", false)).unwrap_err();
    assert!(stale.is_state_limit());
}

#[test]
fn invalid_packet_checks_precede_flow_consistency() {
    let mut h = Harness::new(&[rule(1, "drop", "stream", "HELLO")], 8);
    let data = packet(1, 0x18, b"HELLO", false);
    let mut flow = h.table.observe(&data, |_| {}).unwrap().unwrap();
    flow.direction = FlowDirection::Backward;

    let mut invalid = packet(1, 0x18, b"HELLO", false);
    invalid.ip_header_bytes = usize::MAX;
    invalid.ip_total_length -= 1;
    assert_eq!(
        h.rules.evaluate(&invalid, Some(&flow), None),
        Err(DetectionError::InvalidPacket)
    );
    invalid.ip_header_bytes = data.ip_header_bytes;
    assert_eq!(
        h.rules.evaluate(&invalid, Some(&flow), None),
        Err(DetectionError::InconsistentPayloadLength)
    );
    assert_eq!(
        h.rules.evaluate(&data, Some(&flow), None),
        Err(DetectionError::InconsistentFlow)
    );
    assert_eq!(h.rules.stats().active_flows, 0);
    assert_eq!(h.rules.stats().packets_evaluated, 0);
}

#[test]
fn impossible_reassembly_range_is_rejected_before_state_mutation() {
    let mut h = Harness::new(&[rule(1, "drop", "stream", "HELLO")], 8);
    let data = packet(1, 0x18, b"HELLO", false);
    let flow = h.table.observe(&data, |_| {}).unwrap().unwrap();
    let mut update = h.reassembly.observe(&flow, &data).unwrap();
    update.payload_range = Some(ByteRange { begin: 0, end: 6 });
    let result = h.rules.evaluate(&data, Some(&flow), Some(&update));
    assert!(!result.unwrap_err().is_state_limit());
    assert_eq!(h.rules.stats().active_flows, 0);
    assert_eq!(h.rules.stats().packets_evaluated, 0);
}
