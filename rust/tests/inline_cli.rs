use std::process::Command;

#[test]
fn inline_loads_rules_before_attempting_to_open_the_queue() {
    let directory = std::env::temp_dir().join(format!("miniips-inline-cli-{}", std::process::id()));
    std::fs::create_dir(&directory).expect("create private fixture directory");
    let result = Command::new(env!("CARGO_BIN_EXE_miniips"))
        .args([
            "--mode",
            "inline",
            "--queue-num",
            "0",
            "--enable-inline",
            "--rules",
        ])
        .arg(directory.join("missing.json"))
        .args(["--log", "-"])
        .output();
    std::fs::remove_dir(directory).expect("remove fixture directory");
    let result = result.expect("run inline CLI");
    assert_eq!(result.status.code(), Some(1));
    assert!(result.stdout.is_empty());
    assert_eq!(result.stderr, b"rule_error: Cannot open rule file.\n");
}
