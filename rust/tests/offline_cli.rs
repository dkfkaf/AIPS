use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static NEXT_FIXTURE: AtomicUsize = AtomicUsize::new(0);
const ETHERNET_UDP: [u8; 43] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 8, 0, // Ethernet
    0x45, 0, 0, 29, 0, 0, 0, 0, 64, 17, 0, 0, 192, 0, 2, 1, 198, 51, 100, 2, // IPv4
    0, 53, 0xd4, 0x31, 0, 9, 0, 0,  // UDP
    42, // Body. The CLI reports its length.
];

struct Fixture(PathBuf);

impl Fixture {
    fn new(records: &[&[u8]]) -> Self {
        let filename = format!(
            "miniips-offline-{}-{}.pcap",
            std::process::id(),
            NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed)
        );
        let path = std::env::temp_dir().join(filename);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .expect("create offline fixture");
        let fixture = Self(path);
        file.write_all(&[
            0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 1, 0, 0,
            0,
        ])
        .unwrap();
        for record in records {
            let length = u32::try_from(record.len()).unwrap().to_le_bytes();
            file.write_all(&1_u32.to_le_bytes()).unwrap();
            file.write_all(&250_000_u32.to_le_bytes()).unwrap();
            file.write_all(&length).unwrap();
            file.write_all(&length).unwrap();
            file.write_all(record).unwrap();
        }
        fixture
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

#[test]
fn review_keeps_multiple_alerts_one_receipt_and_diagnostic_counts() {
    let mut quiet = ETHERNET_UDP;
    quiet[42] = 0;
    let mut untracked = ETHERNET_UDP;
    untracked[35] = 54;
    let input = Fixture::new(&[&quiet, &untracked, &untracked, &[0], &[0]]);
    let rules = Fixture(input.0.with_extension("json"));
    fs::write(&rules.0, br#"{"rules":[
      {"sid":1,"priority":1,"enabled":true,"action":"alert","protocol":"udp","scope":"packet","content":"*","message":"A"},
      {"sid":2,"priority":2,"enabled":true,"action":"drop","protocol":"udp","scope":"packet","content":"*","message":"B"}
    ]}"#).unwrap();
    let replay = |args: &[&str]| {
        let result = Command::new(env!("CARGO_BIN_EXE_miniips"))
            .args(["--mode", "pcap", "--input"])
            .arg(&input.0)
            .arg("--rules")
            .arg(&rules.0)
            .args(["--max-flows", "1", "--log", "-"])
            .args(args)
            .output()
            .unwrap();
        assert!(result.status.success(), "{:?}", result.stderr);
        String::from_utf8(result.stdout)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect::<Vec<_>>()
    };
    let full = replay(&[]);
    assert_eq!(full, replay(&["--log-profile", "full"]));
    let review = replay(&["--log-profile", "review"]);
    let kinds: Vec<_> = review
        .iter()
        .map(|row| row["event_type"].as_str().unwrap())
        .collect();
    assert_eq!(
        kinds,
        [
            "engine_error",
            "alert",
            "alert",
            "verdict",
            "alert",
            "alert",
            "verdict",
            "parse_error",
            "stats"
        ]
    );
    for (i, row) in review.iter().enumerate() {
        assert_eq!(row["event_id"], i + 1);
        assert_eq!(row["log_profile"], "review-v1");
        let source = &full[row["source_event_id"].as_u64().unwrap() as usize - 1];
        assert_eq!(source["event_type"], row["event_type"]);
        assert_eq!(source["packet_number"], row["packet_number"]);
    }
    assert!(review[1]["flow_id"].is_null());
    assert_eq!(review[3]["enforced"], false);
    let stats = review.last().unwrap();
    assert_eq!(stats["diagnostics_by_reason"]["capacity_exceeded"], 2);
    assert_eq!(stats["diagnostics_by_reason"]["truncated_ethernet"], 2);
    assert_eq!(stats["log_events_filtered"], full.len() - review.len());
    assert_eq!(stats["log_events_written"], review.len());
    assert_eq!(stats["simulated_drop_packets"], 2);
    assert_eq!(stats["log_events_dropped"], 0);
}

#[test]
fn pcap_cli_reports_packet_metadata_and_continues_after_parse_errors() {
    let fixture = Fixture::new(&[&ETHERNET_UDP, &[0, 0]]);
    let result = Command::new(env!("CARGO_BIN_EXE_miniips"))
        .args(["--mode", "pcap", "--input"])
        .arg(&fixture.0)
        .output()
        .expect("run offline CLI");
    assert!(result.status.success(), "{:?}", result.stderr);
    assert_eq!(
        result.stdout,
        concat!(
            "packet=1 timestamp_us=1250000 protocol=udp src_ip=192.0.2.1 src_port=53 ",
            "dst_ip=198.51.100.2 dst_port=54321 ip_bytes=29 ip_header_bytes=20 ",
            "transport_header_bytes=8 payload_bytes=1 flow_id=1 direction=fwd ",
            "fwd_packets=1 bwd_packets=0 fwd_bytes=29 bwd_bytes=0 stream_status=not_tcp\n",
            "pcap_summary packets=2 parsed=1 skipped=1\n",
            "flow_summary created=1 active=1 expired=0 rejected=0\n",
            "reassembly_summary bytes_emitted=0 overlap_conflicts=0 rejected=0 active=0 ",
            "memory_bytes=0 peak_memory_bytes=0\n"
        )
        .as_bytes()
    );
    assert_eq!(
        result.stderr,
        b"parse_error packet=2 reason=truncated_ethernet\n"
    );
}

#[test]
fn pcap_cli_rule_drop_is_simulated_and_logged() {
    let fixture = Fixture::new(&[&ETHERNET_UDP]);
    let rules = Fixture(fixture.0.with_extension("json"));
    fs::write(
        &rules.0,
        br#"{"rules":[{"sid":1,"enabled":true,"priority":1,"action":"drop","protocol":"udp","scope":"packet","content":"*","message":"Demo"}]}"#,
    )
    .unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_miniips"))
        .args(["--mode", "pcap", "--input"])
        .arg(&fixture.0)
        .arg("--rules")
        .arg(&rules.0)
        .args(["--log", "-"])
        .output()
        .expect("run offline CLI");
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let stdout = String::from_utf8(result.stdout).unwrap();
    let rows: Vec<_> = stdout.lines().collect();
    assert!(
        rows.iter()
            .any(|row| row.contains("\"event_type\":\"alert\""))
    );
    assert!(rows.iter().any(
        |row| row.contains("\"event_type\":\"verdict\"") && row.contains("\"enforced\":false")
    ));
    assert!(
        rows.last()
            .unwrap()
            .contains("\"simulated_drop_packets\":1")
    );
    assert!(rows.last().unwrap().contains("\"actual_drop_packets\":0"));
}

#[test]
fn pcap_console_and_jsonl_agree_on_escaping_and_exclude_pass_from_detections() {
    let fixture = Fixture::new(&[&ETHERNET_UDP]);
    let rules = Fixture(fixture.0.with_extension("json"));
    let log = Fixture(fixture.0.with_extension("jsonl"));
    fs::write(
        &rules.0,
        r#"{"rules":[
          {"sid":1,"priority":1,"enabled":true,"action":"alert","protocol":"udp","scope":"packet","content":"*","message":"한\n\u007f🚀"},
          {"sid":2,"priority":2,"enabled":true,"action":"pass","protocol":"udp","scope":"packet","content":"*","message":"Pass"}
        ]}"#,
    )
    .unwrap();
    let run = Command::new(env!("CARGO_BIN_EXE_miniips"))
        .args(["--mode", "pcap", "--input"])
        .arg(&fixture.0)
        .arg("--rules")
        .arg(&rules.0)
        .arg("--log")
        .arg(&log.0)
        .output()
        .unwrap();
    assert!(run.status.success(), "{:?}", run.stderr);
    let console = String::from_utf8(run.stdout).unwrap();
    let jsonl = fs::read_to_string(&log.0).unwrap();
    let escaped = r#""\ud55c\n\u007f\ud83d\ude80""#;
    assert!(console.contains(&format!("message={escaped}")));
    assert!(jsonl.contains(&format!(r#""message":{escaped}"#)));
    assert_eq!(console.matches("rule_match ").count(), 2);
    assert_eq!(jsonl.matches(r#""event_type":"alert""#).count(), 1);
    let stats: serde_json::Value = serde_json::from_str(jsonl.lines().last().unwrap()).unwrap();
    assert_eq!(stats["detections"], 1);
    assert_eq!(stats["rule_matches_emitted"], 2);
}

#[test]
fn pcap_cli_flow_capacity_leaves_existing_flow_tracked() {
    let mut other = ETHERNET_UDP;
    other[35] = 54;
    let fixture = Fixture::new(&[&ETHERNET_UDP, &other, &ETHERNET_UDP]);
    let result = Command::new(env!("CARGO_BIN_EXE_miniips"))
        .args(["--mode", "pcap", "--input"])
        .arg(&fixture.0)
        .args(["--max-flows", "1"])
        .output()
        .expect("run offline CLI");
    assert!(result.status.success(), "{:?}", result.stderr);
    let output = String::from_utf8(result.stdout).unwrap();
    assert!(output.contains("flow_id=untracked direction=unknown stream_status=not_tcp\n"));
    assert!(output.contains("flow_id=1 direction=fwd fwd_packets=2 bwd_packets=0 fwd_bytes=58"));
    assert!(output.contains("flow_summary created=1 active=1 expired=0 rejected=1\n"));
    assert_eq!(
        result.stderr,
        b"flow_error packet=2 reason=capacity_exceeded\n"
    );
}

#[test]
fn pcap_cli_returns_an_error_for_a_missing_capture_file() {
    let fixture = Fixture::new(&[]);
    let missing = fixture.0.with_extension("missing");
    let result = Command::new(env!("CARGO_BIN_EXE_miniips"))
        .args(["--mode", "pcap", "--input"])
        .arg(missing)
        .output()
        .expect("run offline CLI");
    assert_eq!(result.status.code(), Some(1));
    assert!(result.stdout.is_empty());
    assert!(
        result
            .stderr
            .starts_with(b"capture_error: Cannot open PCAP: ")
    );
}

#[test]
fn pcap_cli_reports_plain_output_write_failure() {
    let fixture = Fixture::new(&[&ETHERNET_UDP]);
    let full = OpenOptions::new().write(true).open("/dev/full").unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_miniips"))
        .args(["--mode", "pcap", "--input"])
        .arg(&fixture.0)
        .stdout(full)
        .output()
        .expect("run offline CLI");
    assert_eq!(result.status.code(), Some(1));
    assert_eq!(result.stderr, b"capture_error: Output stream failed.\n");
}
