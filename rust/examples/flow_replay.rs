//! Offline measurement only. No network, labels, packet contents or sampling.
use miniips::{
    ai::{Schedule, Stamp},
    ai_protocol::Features,
    capture::OfflineCapture,
    engine::{Engine, EngineConfig, EngineEnd},
    flow::FlowSnapshot,
    rules::RuleSet,
};
use serde_json::json;
use std::{
    collections::HashMap,
    error::Error,
    io::{self, Write},
    path::Path,
};

#[derive(Default)]
struct Flow {
    clock: Schedule,
    first_rule_us: Option<i64>,
}

impl Flow {
    fn write(
        &mut self,
        out: &mut impl Write,
        flow: &FlowSnapshot,
        now: i64,
        end: Option<&str>,
    ) -> io::Result<()> {
        if let Some(stamp) = self.clock.observe(flow, now, end.is_some()) {
            #[derive(serde::Serialize)]
            struct Row {
                #[serde(flatten)]
                stamp: Stamp,
                features: Features,
                protocol: &'static str,
            }
            let row = Row {
                stamp,
                features: Features::from(flow),
                protocol: flow.key.protocol.as_str(),
            };
            serde_json::to_writer(&mut *out, &row)?;
            writeln!(out)?;
        }
        if let Some(end) = end {
            writeln!(
                out,
                "{}",
                json!({"flow_id":flow.flow_id,"end":end,
                "first_us":flow.first_seen_us,"last_us":flow.last_seen_us,
                "first_rule_us":self.first_rule_us,"snapshots":self.clock.snapshots})
            )?;
        }
        Ok(())
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args_os().collect();
    if args.len() != 3 {
        return Err("usage: flow_replay CAPTURE RULES".into());
    }
    let mut capture = OfflineCapture::open(Path::new(&args[1]))?;
    let mut engine = Engine::new(
        EngineConfig {
            flows: Default::default(),
            tcp_stream_bytes: 65536,
            tcp_memory_bytes: 134217728,
            rule_state_bytes: 33554432,
        },
        Some(RuleSet::load_file(Path::new(&args[2]))?),
    )?;
    let mut states = HashMap::<u64, Flow>::new();
    let mut out = io::BufWriter::new(io::stdout().lock());
    while let Some(envelope) = capture.next_packet()? {
        let result = engine.inspect(envelope)?;
        if result.processing_error.is_some() {
            return Err("inspection aborted".into());
        }
        for end in result.expired {
            states
                .remove(&end.flow.flow_id)
                .ok_or("missing flow")?
                .write(&mut out, &end.flow, result.watermark_us, Some("expired"))?;
        }
        if let Some(obs) = result.flow {
            let state = states.entry(obs.flow.flow_id).or_default();
            if result
                .decision
                .is_some_and(|d| d.detections().next().is_some())
            {
                state.first_rule_us.get_or_insert(result.watermark_us);
            }
            state.write(&mut out, &obs.flow, result.watermark_us, None)?;
        }
    }
    let finish = engine.finish(EngineEnd::Eof);
    for end in finish.flows {
        states
            .remove(&end.flow.flow_id)
            .ok_or("missing flow")?
            .write(
                &mut out,
                &end.flow,
                finish.stats.watermark_us.unwrap_or_default(),
                Some("eof"),
            )?;
    }
    out.flush()?;
    let stats = finish.stats;
    eprintln!(
        "{}",
        json!({"frames":stats.packets,"tracked":stats.parsed-stats.flow.rejected,
        "flows":stats.flow.created,"rejected":stats.flow.rejected,"detections":stats.detections,
        "incomplete_directions":stats.incomplete_directions})
    );
    Ok(())
}
