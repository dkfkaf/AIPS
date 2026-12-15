use crate::{
    archive::{Archive, Source},
    cases::{Filter, Priority, Review, Sort, Status, group},
    events::{Outcome, read_run},
    import::import,
};
use serde_json::{Value, json};
use std::{fs, path::PathBuf};

fn alert(id: u64) -> Value {
    json!({"event_type":"alert","schema_version":1,"event_id":id,"mode":"pcap","message":"룰",
        "flow_id":1,"direction":"fwd","packet_number":3,"action":"alert","timestamp_us":0,"sid":42})
}
fn lines(rows: &[Value]) -> String {
    rows.iter().map(|v| format!("{v}\n")).collect()
}
fn archive() -> (tempfile::TempDir, Archive) {
    let d = tempfile::tempdir().unwrap();
    let a = Archive {
        root: PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .into(),
        folder: d.path().into(),
    };
    (d, a)
}

#[test]
fn review_diagnostics_and_original_ids() {
    let mut error = alert(1);
    error["event_type"] = json!("engine_error");
    error["reason"] = json!("capacity_exceeded");
    error["log_profile"] = json!("review-v1");
    error["source_event_id"] = json!(4);
    let run = read_run(lines(&[error.clone()]).as_bytes()).unwrap();
    assert_eq!(run.problems["engine_errors"], 1);
    let stats = json!({"event_type":"stats","schema_version":1,"event_id":2,"mode":"pcap",
        "log_profile":"review-v1","source_event_id":7,"log_events_filtered":5,"flows_rejected":3,
        "log_events_written":2,"alert_events_written":0,"capture_complete":true});
    let run = read_run(lines(&[error.clone(), stats.clone()]).as_bytes()).unwrap();
    assert!(run.problems.is_empty());
    error["source_event_id"] = json!(8);
    assert!(read_run(lines(&[error, stats]).as_bytes()).is_err());
}

#[test]
fn multiple_rules_and_simulation() {
    let mut v = alert(3);
    v["event_type"] = json!("verdict");
    v["action"] = json!("drop");
    let run = read_run(lines(&[alert(1), alert(2), v]).as_bytes()).unwrap();
    assert_eq!(run.alerts.len(), 2);
    assert!(run.alerts.iter().all(|a| a.outcome == Outcome::Simulated));
}

#[test]
fn inline_needs_matching_receipt() {
    let mut a = alert(1);
    a["mode"] = json!("inline");
    let v = json!({"event_id":2,"schema_version":1,"mode":"inline","event_type":"verdict","packet_number":3,
      "flow_id":1,"action":"drop","enforced":true,"verdict_attempted":true,"verdict_sent":true,"fallback":false});
    for key in [
        "",
        "flow_id",
        "packet_number",
        "enforced",
        "verdict_sent",
        "fallback",
        "verdict_attempted",
    ] {
        let mut verdict = v.clone();
        verdict.as_object_mut().unwrap().remove(key);
        let r = read_run(lines(&[a.clone(), verdict]).as_bytes()).unwrap();
        assert_eq!(
            r.alerts[0].outcome,
            if key.is_empty() {
                Outcome::Blocked
            } else {
                Outcome::Unknown
            }
        );
    }
}

#[test]
fn broken_lines_and_mixed_runs() {
    let s = lines(&[alert(1), alert(1), alert(3)]) + "bad\n{";
    let r = read_run(s.as_bytes()).unwrap();
    for k in [
        "truncated",
        "duplicate",
        "missing_ids",
        "missing_stats",
        "malformed",
    ] {
        assert_eq!(r.problems[k], 1);
    }
    let mut b = alert(2);
    b["mode"] = json!("live");
    assert!(read_run(lines(&[alert(1), b]).as_bytes()).is_err());
    assert!(read_run(lines(&[alert(2), alert(1)]).as_bytes()).is_err());
    assert!(read_run("x".repeat(65537).as_bytes()).is_err());
}

#[test]
fn grouping_requires_context_and_monotonic_time() {
    for (k, val, n) in [
        ("timestamp_us", json!(10000000), 1),
        ("timestamp_us", json!(10000001), 2),
        ("timestamp_us", json!(-1), 2),
        ("flow_id", Value::Null, 2),
        ("sid", json!(999), 2),
        ("direction", json!("bwd"), 2),
        ("src_port", json!(12), 2),
        ("action", json!("drop"), 2),
    ] {
        let mut b = alert(2);
        b[k] = val;
        let r = read_run(lines(&[alert(1), b]).as_bytes()).unwrap();
        assert_eq!(group(&r.alerts, &Default::default()).len(), n);
    }
}

#[test]
fn split_retains_later_notes_and_original_file() {
    let (_d, a) = archive();
    let input = a.folder.join("테스트.jsonl");
    let rows: Vec<_> = (1..=9)
        .map(|i| {
            let mut e = alert(i);
            e["timestamp_us"] = json!((i - 1) * 10_000_000);
            e
        })
        .collect();
    fs::write(&input, lines(&rows)).unwrap();
    let open = || a.open(Source::File(input.clone())).unwrap();
    let mut session = open();
    let path = a.folder.join(&session.run.id).join("evidence.json");
    let original = fs::read(&path).unwrap();
    let mut stale = open();
    session
        .review(
            1,
            Review {
                status: Status::Closed,
                note: "완료".into(),
                at: 0,
            },
        )
        .unwrap();
    assert!(stale.review(1, Review::default()).is_err());
    assert!(session.split(1, 1).is_err());
    assert!(session.split(0, 0).is_err());
    session.split(0, 3).unwrap();
    let s = open();
    assert_eq!(
        s.cases.iter().map(|c| c.indices.len()).collect::<Vec<_>>(),
        [3, 4, 2]
    );
    assert_eq!(s.state.reviews[&8].note, "완료");
    assert_eq!(fs::read(path).unwrap(), original);
    assert!(a.open(Source::Saved("../bad".into())).is_err());
}

#[test]
fn demo_search_sort_and_history() {
    let (_d, a) = archive();
    let mut s = a.open(Source::Demo).unwrap();
    assert_eq!((s.run.alerts.len(), s.cases.len()), (65, 12));
    assert_eq!(
        s.run.id,
        "8bb6605cb736f182df6cc2f2f9441335ca65fdfd897413000c6fb30896ec6aa6"
    );
    let mut f = Filter::default();
    let rows = |f: &Filter, s: &crate::archive::Session| f.rows(&s.cases, &s.state.reviews);
    assert_eq!(s.cases[rows(&f, &s)[0]].priority, Priority::High);
    f.sort = Sort::Count;
    assert_eq!(rows(&f, &s)[0], 6);
    s.review(
        0,
        Review {
            status: Status::Benign,
            note: "한글 검색".into(),
            at: 0,
        },
    )
    .unwrap();
    f.search = "한글".into();
    assert!(rows(&f, &s).is_empty());
    f.history = true;
    assert_eq!(rows(&f, &s), [0]);
}

#[test]
#[ignore = "requires local D4 samples"]
fn six_captures() {
    let (_d, a) = archive();
    for (i, expected) in [
        (776, 268),
        (4863, 3221),
        (320, 146),
        (1249, 370),
        (306, 143),
        (294, 211),
    ]
    .into_iter()
    .enumerate()
    {
        let s = a.open(Source::Sample(i)).unwrap();
        assert_eq!((s.run.alerts.len(), s.cases.len()), expected);
        assert_eq!(
            s.cases.iter().map(|c| c.indices.len()).sum::<usize>(),
            expected.0
        );
    }
}

#[test]
#[ignore = "requires Linux miniips and the original Friday DDoS capture"]
fn friday_review_import() {
    let (_d, a) = archive();
    let path = a
        .root
        .join("build-b0-work/friday-independent-2026-11-27/ddos.pcapng");
    let session = a.open(Source::File(path)).unwrap();
    let run = &session.run;
    assert!(run.problems.is_empty());
    assert_eq!(run.stats["flows_peak_active"], 11936);
    assert_eq!(run.stats["flows_rejected"], 0);
    assert_eq!(run.stats["reassembly_rejected"], 0);
    assert_eq!(run.alerts.len(), 294);
    assert!(
        run.alerts
            .iter()
            .all(|a| a.outcome == Outcome::Observe && a.event["flow_id"].is_u64())
    );
    assert_eq!(
        session.cases.iter().map(|c| c.indices.len()).sum::<usize>(),
        294
    );
    println!("Friday review groups = {}", session.cases.len());
}

#[test]
#[ignore = "requires Linux miniips and the smoke run"]
fn offline_inputs() {
    let (_d, a) = archive();
    let log = import(&a.root, &a.root.join("build-d-work/smoke.jsonl")).unwrap();
    assert_eq!(log.alerts.len(), 1);
    let run = import(
        &a.root,
        &a.root.join("tests/fixtures/smoke/jsonl_pipeline.pcap"),
    )
    .unwrap();
    assert_eq!(run.mode, "pcap");
    assert_eq!(run.stats["packets_total"], 10);
    assert_eq!(run.stats["log_profile"], "review-v1");
    assert!(run.stats["flows_peak_active"].as_u64().unwrap() > 0);
    assert!(run.stats["log_events_filtered"].as_u64().unwrap() > 0);
    assert!(run.rules_sha256.is_some());
}
