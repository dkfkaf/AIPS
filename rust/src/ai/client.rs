use super::{
    Schedule, Stamp,
    transport::{Reply, Worker},
};
use crate::{
    ai_protocol::{ErrorCode, MAX_PENDING, Mode, Response, request_id},
    engine::{FinishResult, PacketResult},
    events::{CaptureMode, EventLogger},
    flow::FlowSnapshot,
};
use serde::Serialize;
use serde_json::json;
use std::{
    collections::HashMap,
    fs::File,
    io::Read,
    num::NonZeroU64,
    path::PathBuf,
    time::{Duration, Instant},
};

#[derive(Default, Serialize)]
struct Stats {
    eligible: u64,
    submitted: u64,
    completed: u64,
    failed: u64,
    skipped: u64,
    unfinished: u64,
    alerts: u64,
    duplicates: u64,
    backpressure: u64,
    busy: u64,
}

#[derive(Default)]
struct State {
    clock: Schedule,
    rules: u64,
    alerted: bool,
    closed: bool,
    pending: Option<(Stamp, String)>,
    #[cfg(feature = "bench-timing")]
    submitted_at: Option<Instant>,
}

/// State is bounded by the engine flow limit plus at most MAX_PENDING closed flows.
pub struct Client {
    mode: CaptureMode,
    policy: Mode,
    session: u64,
    worker: Option<Worker>,
    flows: HashMap<u64, State>,
    pending: usize,
    stats: Stats,
    watermark: Option<i64>,
}

impl Client {
    pub fn new(mode: CaptureMode, policy: Mode, path: PathBuf) -> Self {
        let mut bytes = [0; 8];
        let worker = File::open("/dev/urandom")
            .and_then(|mut file| file.read_exact(&mut bytes))
            .and_then(|_| Worker::start(path))
            .ok();
        Self {
            mode,
            policy,
            session: u64::from_ne_bytes(bytes),
            worker,
            flows: HashMap::new(),
            pending: 0,
            stats: Stats::default(),
            watermark: None,
        }
    }

    pub fn observe(&mut self, packet: &PacketResult, log: &mut EventLogger<'_>) {
        self.watermark = Some(packet.watermark_us);
        if let Some(obs) = &packet.flow {
            let state = self.flows.entry(obs.flow.flow_id).or_default();
            if let Some(decision) = &packet.decision {
                state.rules += decision.detections().count() as u64;
            }
        }
        self.poll(log);
        for end in &packet.expired {
            self.schedule(&end.flow, true, log);
        }
        if let Some(obs) = &packet.flow {
            self.schedule(&obs.flow, false, log);
        }
    }

    fn schedule(&mut self, flow: &FlowSnapshot, closing: bool, log: &mut EventLogger<'_>) {
        let id = flow.flow_id;
        let Some(state) = self.flows.get_mut(&id) else {
            return;
        };
        state.closed = closing;
        if let Some(stamp) =
            state
                .clock
                .observe(flow, self.watermark.unwrap_or(flow.last_seen_us), closing)
        {
            self.stats.eligible += 1;
            let rid = request_id(
                self.session,
                NonZeroU64::new(self.stats.eligible).expect("positive sequence"),
            );
            let reason = if state.pending.is_some() {
                self.stats.busy += 1;
                "flow_pending"
            } else if self.pending >= MAX_PENDING {
                self.stats.backpressure += 1;
                "backpressure"
            } else if let Some(worker) = &self.worker {
                let request = stamp.request(flow, rid.clone());
                #[cfg(feature = "bench-timing")]
                let submitted = Instant::now();
                if worker.requests.try_send((id, request)).is_ok() {
                    #[cfg(feature = "bench-timing")]
                    {
                        state.submitted_at = Some(submitted);
                    }
                    state.pending = Some((stamp, rid));
                    self.pending += 1;
                    self.stats.submitted += 1;
                    return;
                }
                "worker_unavailable"
            } else {
                "worker_unavailable"
            };
            self.stats.skipped += 1;
            let fields = json!({"snapshot_id":stamp.snapshot_id,"request_id":rid,
                    "reason":reason,"evaluation":"not_evaluated","trigger":stamp.trigger});
            log.ai_event(
                self.mode,
                self.watermark,
                Some(id),
                "ai_skipped",
                "skip",
                fields,
            );
        }
        if closing && state.pending.is_none() {
            self.flows.remove(&id);
        }
    }

    pub fn poll(&mut self, log: &mut EventLogger<'_>) {
        while self.pending > 0 {
            let Some(reply) = self.worker.as_ref().and_then(|w| w.replies.try_recv().ok()) else {
                break;
            };
            self.receive(reply, log);
        }
    }

    fn receive(&mut self, reply: Reply, log: &mut EventLogger<'_>) {
        let id = reply.flow_id;
        let Some(state) = self.flows.get_mut(&id) else {
            return;
        };
        let Some((stamp, rid)) = state.pending.take() else {
            return;
        };
        self.pending -= 1;
        #[cfg(feature = "bench-timing")]
        let elapsed = state.submitted_at.take().map(|t| t.elapsed().as_micros());
        let mut fields = json!({"request_id":rid,"snapshot_id":stamp.snapshot_id,
            "observed_at_us":stamp.observed_at_us,"emitted_at_us":stamp.emitted_at_us,
            "trigger":stamp.trigger,"ai_mode":self.policy,"ipc_us":reply.elapsed_us,
            "rule_detections_for_flow":state.rules,"feature_schema":"flow-v1"});
        #[cfg(feature = "bench-timing")]
        if let Some(us) = elapsed {
            fields["client_us"] = json!(us);
        }
        let mut alert = false;
        let failure = match reply.outcome {
            Ok(Response::Ok {
                score,
                threshold,
                model_version,
                suspicious,
            }) => {
                self.stats.completed += 1;
                fields["model_version"] = json!(model_version);
                fields["ai_score"] = json!(score);
                fields["ai_threshold"] = json!(threshold);
                fields["suspicious"] = json!(suspicious);
                if suspicious {
                    fields["detected_by"] = json!(if state.rules == 0 {
                        "ai_only"
                    } else {
                        "rule_and_ai"
                    });
                    if state.alerted {
                        self.stats.duplicates += 1;
                    } else {
                        state.alerted = true;
                        self.stats.alerts += 1;
                        alert = true;
                    }
                }
                None
            }
            Ok(Response::Error { error_code }) => Some(match error_code {
                ErrorCode::InvalidFeatures => "invalid_features",
                ErrorCode::Unavailable => "unavailable",
                ErrorCode::InferenceFailed => "inference_failed",
            }),
            Err(reason) => Some(reason),
        };
        if let Some(reason) = failure {
            self.stats.failed += 1;
            fields["reason"] = json!(reason);
            fields["evaluation"] = json!("not_evaluated");
            log.ai_event(
                self.mode,
                self.watermark,
                Some(id),
                "ai_error",
                "error",
                fields,
            );
        } else {
            if alert {
                let action = if self.policy == Mode::Alert {
                    "alert"
                } else {
                    "observe"
                };
                log.ai_event(
                    self.mode,
                    self.watermark,
                    Some(id),
                    "ai_alert",
                    action,
                    fields.clone(),
                );
            }
            log.ai_event(
                self.mode,
                self.watermark,
                Some(id),
                "ai_verdict",
                "observe",
                fields,
            );
        }
        if state.closed {
            self.flows.remove(&id);
        }
    }

    /// Only after capture and NFQUEUE have closed may we wait for in-flight results.
    pub fn finish(mut self, result: &FinishResult, log: &mut EventLogger<'_>) {
        self.watermark = result.stats.watermark_us;
        self.poll(log);
        for end in &result.flows {
            self.schedule(&end.flow, true, log);
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        while self.pending > 0 && Instant::now() < deadline {
            let Some(reply) = self.worker.as_ref().and_then(|w| {
                w.replies
                    .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                    .ok()
            }) else {
                break;
            };
            self.receive(reply, log);
        }
        self.stats.unfinished = self.pending as u64;
        for (id, state) in self.flows {
            if let Some((stamp, rid)) = state.pending {
                log.ai_event(
                    self.mode,
                    self.watermark,
                    Some(id),
                    "ai_error",
                    "error",
                    json!({"request_id":rid,"snapshot_id":stamp.snapshot_id,"reason":"unfinished",
                        "evaluation":"not_evaluated"}),
                );
            }
        }
        let mut fields = json!(self.stats);
        fields["ai_mode"] = json!(self.policy);
        fields["ai_candidate_policy"] = json!("all_eligible");
        log.ai_event(
            self.mode,
            self.watermark,
            None,
            "ai_stats",
            "observe",
            fields,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ai_protocol::{MODEL, THRESHOLD};

    #[test]
    fn only_first_alert_is_published_and_later_rules_are_visible() {
        let mut client = Client::new(CaptureMode::Pcap, Mode::Shadow, PathBuf::new());
        let mut bytes = Vec::new();
        let mut log = EventLogger::stdout(&mut bytes);
        for snapshot_id in 1..=2 {
            let state = client.flows.entry(7).or_default();
            state.rules = snapshot_id - 1;
            state.closed = snapshot_id == 2;
            #[cfg(feature = "bench-timing")]
            {
                state.submitted_at = Some(Instant::now());
            }
            state.pending = Some((
                Stamp {
                    flow_id: 7,
                    snapshot_id,
                    observed_at_us: 1,
                    emitted_at_us: 1,
                    trigger: "time",
                },
                format!("request-{snapshot_id}"),
            ));
            client.pending = 1;
            client.receive(
                Reply {
                    flow_id: 7,
                    elapsed_us: 10,
                    outcome: Ok(Response::Ok {
                        model_version: MODEL.into(),
                        threshold: THRESHOLD,
                        score: THRESHOLD,
                        suspicious: true,
                    }),
                },
                &mut log,
            );
        }
        assert_eq!(
            (
                client.stats.alerts,
                client.stats.duplicates,
                client.stats.completed
            ),
            (1, 1, 2)
        );
        assert!(client.flows.is_empty());
        drop(log);
        let rows: Vec<serde_json::Value> = std::str::from_utf8(&bytes)
            .unwrap()
            .lines()
            .map(|s| serde_json::from_str(s).unwrap())
            .collect();
        assert_eq!(rows.len(), 3);
        assert_eq!(
            rows[1].get("client_us").is_some(),
            cfg!(feature = "bench-timing")
        );
        assert_eq!(rows[0]["detected_by"], "ai_only");
        assert_eq!(rows[2]["detected_by"], "rule_and_ai");
    }
}
