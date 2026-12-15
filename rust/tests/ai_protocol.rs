use miniips::ai_protocol::*;
use serde_json::Value;
use std::num::NonZeroU64;

fn examples() -> Value {
    serde_json::from_str(include_str!("../../protocol/ai.examples.json")).unwrap()
}

#[test]
fn shared_cases() {
    let base = examples();
    let pending = parse_request(format!("{}\n", base["request"]).as_bytes()).unwrap();
    let cases: Vec<(String, bool, String, String, String)> =
        serde_json::from_str(include_str!("../../protocol/ai.cases.json")).unwrap();
    let mut failures = Vec::new();
    for (kind, valid, name, from, to) in cases {
        let line = format!("{}\n", base[&kind]);
        assert!(line.contains(&from), "{name}");
        let changed = line.replacen(&from, &to, 1);
        let actual = if kind == "request" {
            parse_request(changed.as_bytes()).is_ok()
        } else {
            parse_response(changed.as_bytes(), &pending).is_ok()
        };
        if actual != valid {
            failures.push(name);
        }
    }
    assert!(failures.is_empty(), "{failures:?}");
}

#[test]
fn frame_boundaries_and_round_trip() {
    let line = examples()["request"].to_string();
    let mut frame = format!("{line:<width$}\n", width = MAX_FRAME - 1).into_bytes();
    let request = parse_request(&frame).unwrap();
    assert_eq!(request.request_id, request_id(1, NonZeroU64::MIN));
    assert_eq!(
        serde_json::to_value(&request).unwrap()["flow_id"],
        "flow-42"
    );
    frame.insert(0, b' ');
    assert!(parse_request(&frame).is_err());
    for bad in [
        line.clone(),
        format!("{line}\r\n"),
        format!("{line}\n{line}\n"),
    ] {
        assert!(parse_request(bad.as_bytes()).is_err());
    }
    assert!(parse_request(b"\xff\n").is_err());
}

#[test]
fn only_non_blocking_modes() {
    assert_eq!(Mode::default(), Mode::Off);
    for mode in ["off", "shadow", "alert"] {
        assert!(serde_json::from_value::<Mode>(Value::from(mode)).is_ok());
    }
    assert!(serde_json::from_str::<Mode>("\"enforce\"").is_err());
}
