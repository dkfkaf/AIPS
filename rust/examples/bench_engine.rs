//! Offline control for measuring inspection without per-packet output.
use miniips::{
    capture::OfflineCapture,
    engine::{Engine, EngineConfig, EngineEnd},
    rules::RuleSet,
};
use serde_json::json;
use std::{error::Error, path::Path};

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args_os().collect();
    if !(2..=3).contains(&args.len()) {
        return Err("usage: bench_engine CAPTURE [RULES]".into());
    }
    let mut capture = OfflineCapture::open(Path::new(&args[1]))?;
    let rules = args
        .get(2)
        .map(|p| RuleSet::load_file(Path::new(p)))
        .transpose()?;
    let mut engine = Engine::new(
        EngineConfig {
            flows: Default::default(),
            tcp_stream_bytes: 65536,
            tcp_memory_bytes: 134217728,
            rule_state_bytes: 33554432,
        },
        rules,
    )?;
    let mut peak_flows = 0;
    while let Some(packet) = capture.next_packet()? {
        let inspected = engine.inspect(packet)?;
        if inspected.processing_error.is_some() {
            return Err("inspection failed".into());
        }
        peak_flows = peak_flows.max(engine.stats().flow.active);
    }
    let stats = engine.finish(EngineEnd::Eof).stats;
    println!(
        "{}",
        json!({
            "packets_total":stats.packets,"packets_parsed":stats.parsed,
            "flows_created":stats.flow.created,"flows_rejected":stats.flow.rejected,
            "peak_flows":peak_flows,"detections":stats.detections,
            "tcp_peak_memory_bytes":stats.tcp.peak_memory_bytes,"reassembly_rejected":stats.tcp.rejected,
            "rule_peak_state_bytes":stats.rules.peak_state_bytes,"rules_enabled":stats.rules_enabled,
            "processing_errors":stats.processing_errors,"capture_complete":stats.capture_complete
        })
    );
    Ok(())
}
