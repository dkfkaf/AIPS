//! C0 wire types. No socket, packet or verdict handling.
use serde::{Deserialize, Serialize};
use std::num::NonZeroU64;

pub const MAX_FRAME: usize = 16 * 1024;
pub const MAX_PENDING: usize = 1024;
pub const TIMEOUT_MS: u64 = 100;
pub const MODEL: &str = "lightgbm-flow-v1-b5-1";
pub const THRESHOLD: f64 = 0.9758000793033347;
const MAX_COUNT: u64 = (1 << 53) - 1;

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    #[default]
    Off,
    Shadow,
    Alert,
}

pub fn request_id(session: u64, sequence: NonZeroU64) -> String {
    format!("req-{session:016x}{sequence:016x}")
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Reply {
    pub schema_version: String,
    pub request_id: String,
    pub flow_id: String,
    pub snapshot_id: u64,
    pub feature_schema: String,
    #[serde(flatten)]
    pub body: Response,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub schema_version: String,
    pub request_id: String,
    pub flow_id: String,
    pub snapshot_id: u64,
    pub feature_schema: String,
    pub captured_at_ms: u64,
    #[serde(deserialize_with = "string_enum")]
    pub protocol: Protocol,
    #[serde(deserialize_with = "feature_object")]
    pub features: Features,
}

// Serde also accepts externally tagged objects for unit enums and arrays for structs.
// The IPC schema requires a string and a named object respectively.
fn string_enum<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    data: D,
) -> Result<T, D::Error> {
    T::deserialize(serde::de::value::StringDeserializer::new(
        String::deserialize(data)?,
    ))
}

fn feature_object<'de, D: serde::Deserializer<'de>>(data: D) -> Result<Features, D::Error> {
    struct Named;
    impl<'de> serde::de::Visitor<'de> for Named {
        type Value = Features;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("named Flow-v1 features")
        }
        fn visit_map<M: serde::de::MapAccess<'de>>(self, map: M) -> Result<Features, M::Error> {
            Features::deserialize(serde::de::value::MapAccessDeserializer::new(map))
        }
    }
    data.deserialize_map(Named)
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Tcp,
    Udp,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Features {
    pub duration_ms: f64,
    pub fwd_packets: u64,
    pub bwd_packets: u64,
    pub fwd_bytes: u64,
    pub bwd_bytes: u64,
    pub fwd_pkt_len_mean: f64,
    pub bwd_pkt_len_mean: f64,
    pub fwd_iat_mean_ms: f64,
    pub bwd_iat_mean_ms: f64,
    pub syn_count: u64,
    pub ack_count: u64,
    pub fin_count: u64,
    pub rst_count: u64,
    pub psh_count: u64,
    pub packets_per_second: f64,
    pub bytes_per_second: f64,
}

impl Features {
    fn valid(&self) -> bool {
        let counts = [
            self.fwd_packets,
            self.bwd_packets,
            self.fwd_bytes,
            self.bwd_bytes,
            self.syn_count,
            self.ack_count,
            self.fin_count,
            self.rst_count,
            self.psh_count,
        ];
        let values = [
            self.duration_ms,
            self.fwd_pkt_len_mean,
            self.bwd_pkt_len_mean,
            self.fwd_iat_mean_ms,
            self.bwd_iat_mean_ms,
            self.packets_per_second,
            self.bytes_per_second,
        ];
        counts.into_iter().all(|n| n <= MAX_COUNT)
            && values.into_iter().all(|n| (0.0..=1e30).contains(&n))
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    InvalidFeatures,
    Unavailable,
    InferenceFailed,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "status", rename_all = "lowercase", deny_unknown_fields)]
pub enum Response {
    Ok {
        model_version: String,
        score: f64,
        threshold: f64,
        suspicious: bool,
    },
    Error {
        #[serde(deserialize_with = "string_enum")]
        error_code: ErrorCode,
    },
}

#[derive(Debug, thiserror::Error)]
pub enum Invalid {
    #[error("invalid AI frame")]
    Frame,
    #[error("invalid AI JSON")]
    Json(#[from] serde_json::Error),
    #[error("invalid AI message")]
    Message,
}

fn decode<T: serde::de::DeserializeOwned>(frame: &[u8]) -> Result<T, Invalid> {
    let Some(line) = frame.strip_suffix(b"\n") else {
        return Err(Invalid::Frame);
    };
    if frame.len() > MAX_FRAME
        || !line.trim_ascii_start().starts_with(b"{")
        || line.contains(&b'\n')
        || line.contains(&b'\r')
    {
        return Err(Invalid::Frame);
    }
    Ok(serde_json::from_slice(line)?)
}

pub fn parse_request(frame: &[u8]) -> Result<Request, Invalid> {
    let req = decode::<Request>(frame)?;
    let id = req
        .request_id
        .strip_prefix("req-")
        .ok_or(Invalid::Message)?;
    let flow = req.flow_id.strip_prefix("flow-").ok_or(Invalid::Message)?;
    if req.schema_version != "1.0"
        || req.feature_schema != "flow-v1"
        || id.len() != 32
        || !id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        || id.ends_with("0000000000000000")
        || !(1..=18).contains(&flow.len())
        || flow.starts_with('0')
        || !flow.bytes().all(|b| b.is_ascii_digit())
        || !(1..=MAX_COUNT).contains(&req.snapshot_id)
        || req.captured_at_ms > MAX_COUNT
        || !req.features.valid()
    {
        return Err(Invalid::Message);
    }
    Ok(req)
}

pub fn parse_response(frame: &[u8], pending: &Request) -> Result<Response, Invalid> {
    let msg = decode::<Reply>(frame)?;
    if msg.request_id != pending.request_id
        || msg.flow_id != pending.flow_id
        || msg.snapshot_id != pending.snapshot_id
        || msg.schema_version != pending.schema_version
        || msg.feature_schema != pending.feature_schema
    {
        return Err(Invalid::Message);
    }
    if let Response::Ok {
        model_version,
        score,
        threshold,
        suspicious,
    } = &msg.body
        && (model_version != MODEL
            || !(0.0..=1.0).contains(score)
            || *threshold != THRESHOLD
            || *suspicious != (score >= threshold))
    {
        return Err(Invalid::Message);
    }
    Ok(msg.body)
}
