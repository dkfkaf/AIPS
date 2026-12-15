use std::ffi::OsString;
use std::path::Path;
use std::time::Duration;

use miniips::cli::{Capture, Command, Config, LogDestination, UsageError, parse};

fn arguments(values: &[&str]) -> Vec<OsString> {
    values.iter().map(OsString::from).collect()
}

fn capture(values: &[&str]) -> Config {
    let Command::Capture(config) = parse(arguments(values)).expect("capture command should parse")
    else {
        panic!("expected a capture command");
    };
    config
}

fn assert_usage_error(values: &[&str]) {
    assert_eq!(parse(arguments(values)), Err(UsageError), "{values:?}");
}

#[test]
fn help_and_version_are_standalone_commands() {
    assert_eq!(parse(arguments(&["--help"])), Ok(Command::Help));
    assert_eq!(parse(arguments(&["--version"])), Ok(Command::Version));
    for values in [
        &[][..],
        &["--help", "--version"],
        &["--help", "--mode", "pcap", "--input", "trace.pcap"],
        &["--version", "--mode", "pcap", "--input", "trace.pcap"],
    ] {
        assert_usage_error(values);
    }
}

#[test]
fn review_requires_offline_rules_and_a_log_without_ai() {
    let review = ["--log-profile", "review", "--rules", "r", "--log", "-"];
    for mode in [
        &["--mode", "live", "--interface", "eth0"][..],
        &["--mode", "inline", "--queue-num", "1", "--enable-inline"],
        &["--mode", "pcap", "--input", "f", "--ai-mode", "shadow"],
    ] {
        assert_usage_error(&[mode, &review].concat());
    }
    for missing in [&["--rules", "r"], &["--log", "-"]] {
        assert_usage_error(
            &[
                &[
                    "--mode",
                    "pcap",
                    "--input",
                    "file",
                    "--log-profile",
                    "review",
                ][..],
                missing,
            ]
            .concat(),
        );
    }
}

#[test]
fn pcap_mode_keeps_existing_defaults() {
    let config = capture(&["--mode", "pcap", "--input", "한글 trace.pcapng"]);
    assert!(config.ai_socket.is_none());
    assert!(!config.tcp_grow);
    assert_usage_error(&["--mode", "live", "--interface", "eth0", "--tcp-grow"]);
    assert_usage_error(&[
        "--mode",
        "inline",
        "--queue-num",
        "1",
        "--enable-inline",
        "--tcp-grow",
    ]);
    assert_eq!(config.ai_mode, miniips::ai_protocol::Mode::Off);
    assert_eq!(
        config.capture,
        Capture::Pcap(Path::new("한글 trace.pcapng").into())
    );
    assert_eq!(config.max_flows, 10_000);
    assert_eq!(config.flow_idle_timeout, Duration::from_secs(120));
    assert_eq!(config.tcp_stream_bytes, 65_536);
    assert_eq!(config.tcp_memory_bytes, 134_217_728);
    assert_eq!(config.rule_state_bytes, 33_554_432);
    assert_eq!(config.rules, None);
    assert_eq!(config.log, None);
}

#[test]
fn ai_only_accepts_local_nonblocking_modes() {
    let args = ["--mode", "pcap", "--input", "test.pcap"];
    for invalid in [
        &["--ai-mode", "enforce"][..],
        &["--ai-socket", "/tmp/test"],
        &["--ai-mode", "alert", "--ai-socket", "relative"],
    ] {
        assert_usage_error(&[&args[..], invalid].concat());
    }
    let config = capture(
        &[
            &args[..],
            &["--ai-mode", "shadow", "--ai-socket", "/run/user/1/test"],
        ]
        .concat(),
    );
    assert_eq!(config.log, Some(LogDestination::Stdout));
    assert_eq!(
        config.ai_socket.as_deref(),
        Some(Path::new("/run/user/1/test"))
    );
}

#[test]
fn explicit_values_are_typed_and_leading_zeros_are_decimal() {
    let config = capture(&[
        "--rules",
        "rules/test.json",
        "--input",
        "trace.pcap",
        "--log",
        "-",
        "--rule-state-bytes",
        "010",
        "--max-flows",
        "00008",
        "--tcp-stream-bytes",
        "017",
        "--tcp-memory-bytes",
        "20",
        "--mode",
        "pcap",
        "--flow-idle-timeout-seconds",
        "003",
    ]);
    assert_eq!(config.rules.as_deref(), Some(Path::new("rules/test.json")));
    assert_eq!(config.log, Some(LogDestination::Stdout));
    assert_eq!(config.rule_state_bytes, 10);
    assert_eq!(config.max_flows, 8);
    assert_eq!(config.tcp_stream_bytes, 17);
    assert_eq!(config.tcp_memory_bytes, 20);
    assert_eq!(config.flow_idle_timeout, Duration::from_secs(3));
}

#[test]
fn live_and_inline_have_separate_typed_inputs() {
    let live = capture(&[
        "--interface",
        "test device",
        "--packet-count",
        "7",
        "--mode",
        "live",
        "--log",
        "events.jsonl",
    ]);
    assert_eq!(
        live.capture,
        Capture::Live {
            interface: OsString::from("test device"),
            packet_limit: Some(7),
        }
    );
    assert_eq!(
        live.log,
        Some(LogDestination::File(Path::new("events.jsonl").into()))
    );
    for (value, number) in [("0", 0), ("00008", 8), ("65535", u16::MAX)] {
        let inline = capture(&[
            "--enable-inline",
            "--mode",
            "inline",
            "--queue-num",
            value,
            "--packet-count",
            "10",
        ]);
        assert_eq!(
            inline.capture,
            Capture::Inline {
                queue_number: number,
                packet_limit: Some(10),
            }
        );
    }
}

#[test]
fn malformed_or_repeated_options_are_usage_errors() {
    for values in [
        &["--mode=pcap", "--input", "trace.pcap"][..],
        &["--mode", "pcap", "--input", ""],
        &["--mode", "pcap", "--input", "--help"],
        &["--mode", "pcap", "--input"],
        &["--mode", "pcap", "--input", "a", "b"],
        &["--mode", "pcap", "--input", "a", "--"],
        &["--mode", "pcap", "--input", "a", "--extra", "b"],
        &["--mode", "pcap", "--input", "{}", "--input", "%%"],
        &["--mode", "live", "--interface", "device", "--mode", "live"],
        &[
            "--mode",
            "inline",
            "--queue-num",
            "0",
            "--enable-inline",
            "--enable-inline",
        ],
        &[
            "--mode",
            "inline",
            "--queue-num",
            "0",
            "--enable-inline=false",
        ],
    ] {
        assert_usage_error(values);
    }
}

#[test]
fn incomplete_and_inconsistent_modes_are_usage_errors() {
    for values in [
        &["--mode", "pcap"][..],
        &["--mode", "live"],
        &["--mode", "any", "--input", "trace.pcap"],
        &[
            "--mode",
            "pcap",
            "--input",
            "trace.pcap",
            "--interface",
            "device",
        ],
        &[
            "--mode",
            "pcap",
            "--input",
            "trace.pcap",
            "--packet-count",
            "2",
        ],
        &[
            "--mode",
            "pcap",
            "--input",
            "trace.pcap",
            "--queue-num",
            "0",
        ],
        &["--mode", "live", "--interface", "device", "--enable-inline"],
        &[
            "--mode",
            "live",
            "--interface",
            "device",
            "--input",
            "trace.pcap",
        ],
        &["--mode", "inline", "--queue-num", "0"],
        &[
            "--mode",
            "inline",
            "--enable-inline",
            "--interface",
            "device",
        ],
        &[
            "--mode",
            "inline",
            "--queue-num",
            "0",
            "--enable-inline",
            "--input",
            "trace.pcap",
        ],
        &[
            "--mode",
            "pcap",
            "--input",
            "trace.pcap",
            "--rule-state-bytes",
            "8",
        ],
    ] {
        assert_usage_error(values);
    }
}

#[test]
fn numeric_options_require_in_range_ascii_decimals() {
    for value in [
        "0",
        "-1",
        "+1",
        "1 ",
        " 1",
        "0x10",
        "1_0",
        "1e2",
        "１",
        "18446744073709551616",
    ] {
        assert_usage_error(&[
            "--mode",
            "pcap",
            "--input",
            "trace.pcap",
            "--max-flows",
            value,
        ]);
    }
    for (option, value) in [
        ("--flow-idle-timeout-seconds", "9223372036855"),
        ("--tcp-stream-bytes", "2147483648"),
        ("--tcp-memory-bytes", "0"),
    ] {
        assert_usage_error(&["--mode", "pcap", "--input", "trace.pcap", option, value]);
    }
    assert_usage_error(&[
        "--mode",
        "live",
        "--interface",
        "device",
        "--packet-count",
        "0",
    ]);
    assert_usage_error(&[
        "--mode",
        "inline",
        "--queue-num",
        "65536",
        "--enable-inline",
    ]);
    let config = capture(&[
        "--mode",
        "live",
        "--interface",
        "device",
        "--packet-count",
        "18446744073709551615",
        "--tcp-stream-bytes",
        "2147483647",
        "--flow-idle-timeout-seconds",
        "9223372036854",
    ]);
    assert_eq!(config.tcp_stream_bytes, 2_147_483_647);
    assert_eq!(config.flow_idle_timeout.as_secs(), 9_223_372_036_854);
    assert_eq!(
        config.capture,
        Capture::Live {
            interface: OsString::from("device"),
            packet_limit: Some(u64::MAX),
        }
    );
}

#[cfg(unix)]
#[test]
fn non_utf8_paths_and_interface_names_are_preserved() {
    use std::os::unix::ffi::OsStringExt;

    let raw = OsString::from_vec(b"trace-\xff.pcap".to_vec());
    let Command::Capture(config) = parse(vec![
        "--mode".into(),
        "pcap".into(),
        "--input".into(),
        raw.clone(),
    ])
    .unwrap() else {
        panic!("expected a PCAP command");
    };
    assert_eq!(config.capture, Capture::Pcap(raw.into()));

    let interface = OsString::from_vec(b"iface-\xff".to_vec());
    let Command::Capture(config) = parse(vec![
        "--mode".into(),
        "live".into(),
        "--interface".into(),
        interface.clone(),
    ])
    .unwrap() else {
        panic!("expected a live command");
    };
    assert_eq!(
        config.capture,
        Capture::Live {
            interface,
            packet_limit: None,
        }
    );
}
