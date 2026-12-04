use std::process::Command;

use serde_json::Value;

#[test]
fn live_open_failure_publishes_incomplete_run_without_a_capture() {
    let result = Command::new(env!("CARGO_BIN_EXE_miniips"))
        .args([
            "--mode",
            "live",
            "--interface",
            "no_such_ids0",
            "--log",
            "-",
        ])
        .output()
        .expect("run live CLI with a nonexistent device");
    assert_eq!(result.status.code(), Some(1));
    let output = String::from_utf8(result.stdout).unwrap();
    let rows: Vec<Value> = output
        .lines()
        .map(|row| serde_json::from_str(row).unwrap())
        .collect();
    assert_eq!(rows.len(), 2, "{output}");
    assert_eq!(rows[0]["event_type"], "engine_error");
    assert_eq!(rows[1]["event_type"], "stats");
    for row in &rows {
        assert_eq!(row["mode"], "live");
        assert_eq!(row["enforced"], false);
    }
    assert_eq!(rows[1]["run_complete"], false);
    assert_eq!(rows[1]["stop_reason"], "error");
    assert_eq!(rows[1]["capture_stats"]["status"], "not_open");
    assert_eq!(rows[1]["actual_drop_packets"], 0);
    let errors = String::from_utf8(result.stderr).unwrap();
    assert!(
        errors.contains("live_summary packets=0 parsed=0 skipped=0"),
        "{errors}"
    );
    assert!(!errors.contains("live_ready"), "{errors}");
}
