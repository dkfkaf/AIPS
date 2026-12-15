use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap},
    io::{BufRead, Read},
    sync::Arc,
};

#[derive(Deserialize, Serialize)]
pub struct Run {
    pub id: String,
    pub mode: String,
    pub problems: BTreeMap<String, u64>,
    pub alerts: Vec<Alert>,
    pub stats: Value,
    pub bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rules_sha256: Option<String>,
}

#[derive(Deserialize, Serialize)]
pub struct Alert {
    pub event: Value,
    pub verdict: Option<Arc<Value>>,
    pub outcome: Outcome,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    Observe,
    Simulated,
    Allowed,
    Blocked,
    Unknown,
}

impl Outcome {
    pub fn label(self) -> &'static str {
        match self {
            Self::Observe => "관찰 · 실제 차단 없음",
            Self::Simulated => "모의 차단 · 실제 차단 없음",
            Self::Allowed => "인라인 허용 전송 성공",
            Self::Blocked => "인라인 차단 전송 성공",
            Self::Unknown => "판정 미확인",
        }
    }
}

fn outcome(mode: &str, v: &Value) -> Outcome {
    match (mode, v["action"].as_str()) {
        ("inline", _)
            if v["enforced"] != true
                || v["verdict_attempted"] != true
                || v["verdict_sent"] != true
                || v["fallback"] != false =>
        {
            Outcome::Unknown
        }
        ("inline", Some("drop")) => Outcome::Blocked,
        ("inline", Some("allow")) => Outcome::Allowed,
        (_, Some("drop")) => Outcome::Simulated,
        (_, Some("allow")) => Outcome::Observe,
        _ => Outcome::Unknown,
    }
}

fn positive(n: &Value) -> Option<u64> {
    n.as_u64().filter(|x| (1..1 << 53).contains(x))
}

fn valid(e: &Value) -> bool {
    matches!(e["action"].as_str(), Some("alert" | "drop"))
        && positive(&e["sid"]).is_some()
        && positive(&e["packet_number"]).is_some()
        && e["message"].is_string()
        && (e["flow_id"].is_null() || positive(&e["flow_id"]).is_some())
        && ["timestamp_us", "src_port", "dst_port"]
            .iter()
            .all(|k| e[*k].is_null() || e[*k].is_i64())
        && ["direction", "protocol", "src_ip", "dst_ip"]
            .iter()
            .all(|k| e[*k].is_null() || e[*k].is_string())
}

impl Run {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            matches!(self.mode.as_str(), "inline" | "live" | "pcap")
                && self.alerts.len() <= 100_000,
            "지원하지 않는 기록입니다."
        );
        let mut last = 0;
        for a in &self.alerts {
            let e = &a.event;
            let id = positive(&e["event_id"]).unwrap_or_default();
            ensure!(
                id > last && valid(e) && e["event_type"] == "alert" && e["mode"] == self.mode,
                "저장된 경고 형식을 확인하세요."
            );
            last = id;
            let actual = match a.verdict.as_deref() {
                Some(v)
                    if v["mode"] == self.mode
                        && v["event_type"] == "verdict"
                        && v["packet_number"] == e["packet_number"]
                        && v["flow_id"] == e["flow_id"]
                        && positive(&v["event_id"]).is_some_and(|n| n > id) =>
                {
                    outcome(&self.mode, v)
                }
                _ => Outcome::Unknown,
            };
            ensure!(a.outcome == actual, "경고와 판정이 일치하지 않습니다.");
        }
        Ok(())
    }
}

pub fn read_run(mut input: impl BufRead) -> Result<Run> {
    const MAX_LINE: u64 = 65536;
    let mut hash = Sha256::new();
    let mut bytes = 0;
    let mut problems = BTreeMap::new();
    let mut warn = |key: &str, n: u64| *problems.entry(key.to_owned()).or_insert(0) += n;
    let mut mode = String::new();
    let mut stats = Value::Null;
    let mut alerts: Vec<Alert> = Vec::new();
    let mut pending: HashMap<u64, Vec<usize>> = HashMap::new();
    let (mut line, mut previous) = (Vec::new(), Vec::new());
    let mut last = 0;
    let mut capacity_errors = 0;
    let mut review = None;
    let mut source_id = 0;
    loop {
        line.clear();
        let size = input
            .by_ref()
            .take(MAX_LINE + 1)
            .read_until(b'\n', &mut line)? as u64;
        if size == 0 {
            break;
        }
        ensure!(size <= MAX_LINE, "한 줄이 65,536바이트를 넘었습니다.");
        hash.update(&line);
        bytes += size;
        if !line.ends_with(b"\n") {
            warn("truncated", 1);
            break;
        }
        let Ok(row) = serde_json::from_slice::<Value>(&line) else {
            warn("malformed", 1);
            continue;
        };
        let (Some(id), Some(kind), true) = (
            positive(&row["event_id"]),
            row["event_type"].as_str(),
            row["schema_version"] == 1,
        ) else {
            warn("malformed", 1);
            continue;
        };
        if id == last && line == previous {
            warn("duplicate", 1);
            continue;
        }
        ensure!(
            id > last && stats.is_null(),
            "이벤트 번호가 역전됐거나 실행이 섞였습니다."
        );
        let m = row["mode"].as_str().unwrap_or_default();
        ensure!(
            matches!(m, "pcap" | "live" | "inline") && (mode.is_empty() || mode == m),
            "실행 모드를 확인하세요. 한 실행씩 열 수 있습니다."
        );
        if mode.is_empty() {
            mode = m.to_owned();
        }
        if id > last + 1 {
            warn("missing_ids", id - last - 1);
        }
        let compact = row["log_profile"] == "review-v1";
        ensure!(
            *review.get_or_insert(compact) == compact && (compact || row["log_profile"].is_null()),
            "서로 다른 로그 형식이 섞였거나 지원하지 않는 형식입니다."
        );
        if compact {
            let source = positive(&row["source_event_id"]).unwrap_or(0);
            ensure!(
                m == "pcap" && source > source_id && source >= id,
                "검토용 로그의 원본 이벤트 번호를 확인하세요."
            );
            source_id = source;
        }
        last = id;
        std::mem::swap(&mut line, &mut previous);
        let packet = positive(&row["packet_number"]);
        match kind {
            "alert" if !valid(&row) => warn("invalid_alert", 1),
            "alert" => {
                ensure!(
                    alerts.len() < 100_000,
                    "한 실행에서 경고 10만 건까지 지원합니다."
                );
                pending
                    .entry(packet.unwrap_or_default())
                    .or_default()
                    .push(alerts.len());
                alerts.push(Alert {
                    event: row,
                    verdict: None,
                    outcome: Outcome::Unknown,
                });
            }
            "verdict" => {
                if let Some(indices) = packet.and_then(|p| pending.remove(&p)) {
                    let v = Arc::new(row);
                    for i in indices {
                        let a = &mut alerts[i];
                        if a.event["flow_id"] == v["flow_id"] {
                            a.outcome = outcome(&mode, &v);
                            a.verdict = Some(v.clone());
                        }
                    }
                }
            }
            "stats" => stats = row,
            "engine_error" if row["reason"] == "capacity_exceeded" => capacity_errors += 1,
            "engine_error" | "error" | "capture_error" | "queue_error" => warn("engine_errors", 1),
            _ => {}
        }
    }
    ensure!(last > 0, "유효한 MiniIPS JSONL 이벤트가 없습니다.");
    if capacity_errors > 0 && stats["flows_rejected"].as_u64().unwrap_or(0) < capacity_errors {
        warn("engine_errors", capacity_errors);
    }
    if stats.is_null() {
        warn("missing_stats", 1);
    } else if (review == Some(true) && stats["log_events_filtered"] != source_id - last)
        || stats["log_events_written"] != last
        || stats["alert_events_written"] != alerts.len() as u64
        || stats
            .get("run_complete")
            .unwrap_or(&stats["capture_complete"])
            != true
        || ["log_events_failed", "log_events_dropped"]
            .iter()
            .any(|k| !stats[*k].is_null() && stats[*k] != 0)
    {
        warn("incomplete", 1);
    }
    let unknown = alerts
        .iter()
        .filter(|a| a.outcome == Outcome::Unknown)
        .count();
    if unknown > 0 {
        warn("unverified", unknown as u64);
    }
    Ok(Run {
        id: format!("{:x}", hash.finalize()),
        mode,
        alerts,
        stats,
        bytes,
        problems,
        rules_sha256: None,
    })
}
