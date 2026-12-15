use crate::events::Alert;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::cmp::Reverse;
use std::collections::{BTreeSet, HashMap};

#[derive(PartialEq, Eq, PartialOrd, Ord, Clone, Copy, Debug)]
pub enum Priority {
    High,
    Medium,
    Low,
}

impl Priority {
    pub fn label(self) -> &'static str {
        match self {
            Self::High => "우선",
            Self::Medium => "주의",
            Self::Low => "일반",
        }
    }
}

#[derive(Default, PartialEq, Eq, Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    #[default]
    New,
    Checking,
    Escalate,
    Benign,
    Closed,
}

impl Status {
    pub fn done(self) -> bool {
        matches!(self, Self::Benign | Self::Closed)
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::New => "미검토",
            Self::Checking => "검토 중",
            Self::Escalate => "추가 확인",
            Self::Benign => "오탐 확인",
            Self::Closed => "검토 완료",
        }
    }
}

#[derive(Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct Review {
    pub status: Status,
    pub note: String,
    #[serde(default)]
    pub at: u64,
}

pub struct Case {
    pub id: u64,
    pub indices: Vec<usize>,
    pub priority: Priority,
    pub first: Option<i64>,
    pub last: Option<i64>,
    pub src: String,
    pub dst: String,
    search: String,
}

fn addr(ip: &Value, port: &Value) -> String {
    format!(
        "{}:{}",
        ip.as_str().unwrap_or("미상"),
        port.as_i64().map_or_else(|| "-".into(), |p| p.to_string())
    )
}

impl Case {
    fn new(e: &Value, id: u64, when: Option<i64>) -> Self {
        let priority = match e["sid"].as_u64() {
            _ if e["action"] == "drop" => Priority::High,
            Some(9101 | 9104 | 9105) => Priority::High,
            Some(9106 | 9107 | 9109) => Priority::Low,
            _ => Priority::Medium,
        };
        let src = addr(&e["src_ip"], &e["src_port"]);
        let dst = addr(&e["dst_ip"], &e["dst_port"]);
        let search = format!(
            "{} {} {src} {dst}",
            e["message"].as_str().unwrap_or_default(),
            e["sid"]
        )
        .to_lowercase();
        Self {
            id,
            indices: Vec::new(),
            priority,
            first: when,
            last: when,
            src,
            dst,
            search,
        }
    }
    fn within(&self, t: i64) -> bool {
        matches!((self.first,self.last),(Some(first),Some(last)) if t>=last && t-last<=10_000_000 && t-first<=60_000_000)
    }
}

pub fn group(alerts: &[Alert], splits: &BTreeSet<u64>) -> Vec<Case> {
    let mut active = HashMap::new();
    let mut cases: Vec<Case> = vec![];
    for (i, alert) in alerts.iter().enumerate() {
        let e = &alert.event;
        let id = e["event_id"].as_u64().unwrap_or_default();
        let when = e["timestamp_us"].as_i64();
        let key = (
            [
                "flow_id",
                "sid",
                "action",
                "direction",
                "protocol",
                "src_ip",
                "src_port",
                "dst_ip",
                "dst_port",
            ]
            .map(|k| &e[k]),
            alert.outcome,
        );
        let mut index = cases.len();
        if let Some(t) = when.filter(|t| {
            *t >= 0
                && !e["flow_id"].is_null()
                && matches!(e["direction"].as_str(), Some("fwd" | "bwd"))
        }) {
            let prev = active.entry(key).or_insert(index);
            if !splits.contains(&id) && cases.get(*prev).is_some_and(|c| c.within(t)) {
                index = *prev;
            } else {
                *prev = index;
            }
        }
        if index == cases.len() {
            cases.push(Case::new(e, id, when));
        }
        cases[index].indices.push(i);
        cases[index].last = when;
    }
    cases
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
pub enum Sort {
    #[default]
    Priority,
    Latest,
    Count,
}

#[derive(Default, Clone, PartialEq, Eq)]
pub struct Filter {
    pub history: bool,
    pub search: String,
    pub priority: Option<Priority>,
    pub status: Option<Status>,
    pub sort: Sort,
}

impl Filter {
    pub fn rows(&self, cases: &[Case], reviews: &HashMap<u64, Review>) -> Vec<usize> {
        let q = self.search.trim().to_lowercase();
        let mut rows: Vec<_> = (0..cases.len())
            .filter(|&i| {
                let c = &cases[i];
                let review = reviews.get(&c.id);
                let status = review.map(|r| r.status).unwrap_or_default();
                self.history == status.done()
                    && self.priority.is_none_or(|p| p == c.priority)
                    && self.status.is_none_or(|s| s == status)
                    && (q.is_empty()
                        || c.search.contains(&q)
                        || review.is_some_and(|r| r.note.to_lowercase().contains(&q)))
            })
            .collect();
        rows.sort_unstable_by_key(|&i| {
            let c = &cases[i];
            (
                (self.sort == Sort::Priority).then_some(c.priority),
                Reverse((self.sort == Sort::Count).then_some(c.indices.len())),
                Reverse(c.last),
                c.id,
            )
        });
        rows
    }
}
