//! Read and validate rule files before packet inspection starts.

use std::borrow::Cow;
use std::collections::HashSet;
use std::fmt;
use std::fs::File;
use std::io::Read;
use std::path::Path;

use memchr::memmem::FinderRev;
use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};

use super::{Rule, RuleAction, RuleProtocol, RuleScope, RuleSet};

const MAX_FILE_BYTES: usize = 1_048_576;
const MAX_RULES: usize = 1024;
const MAX_JSON_DEPTH: usize = 8;
const INVALID_JSON: &str = "Invalid JSON syntax, type, encoding or numeric range.";
const INVALID_ROOT: &str = "Expected one rules array with at most 1024 entries.";
const EXCESSIVE_DEPTH: &str = "JSON nesting exceeds depth 8.";
const DUPLICATE_KEY: &str = "Duplicate JSON object key.";
const REQUIRED_FIELDS: [&str; 8] = [
    "sid", "enabled", "priority", "action", "protocol", "scope", "content", "message",
];

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct RuleLoadError(String);

impl From<&str> for RuleLoadError {
    fn from(message: &str) -> Self {
        Self(message.to_owned())
    }
}

impl RuleSet {
    pub fn load_file(path: &Path) -> Result<Self, RuleLoadError> {
        let mut file = File::open(path)
            .map_err(|_| RuleLoadError::from("Cannot open rule file."))?
            .take(MAX_FILE_BYTES as u64 + 1);
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)
            .map_err(|_| RuleLoadError::from("Cannot read rule file."))?;
        Self::parse(&bytes)
    }

    pub fn parse(source: &[u8]) -> Result<Self, RuleLoadError> {
        if source.len() > MAX_FILE_BYTES {
            return Err("Rule file exceeds 1 MiB.".into());
        }
        if source.contains(&0) {
            return Err("Unexpected NUL in JSON source.".into());
        }
        let root = parse_json(source.strip_prefix(b"\xef\xbb\xbf").unwrap_or(source))?;
        let Value::Object(mut root) = root else {
            return Err(INVALID_ROOT.into());
        };
        let Some(Value::Array(items)) = root.remove("rules") else {
            return Err(INVALID_ROOT.into());
        };
        if !root.is_empty() || items.len() > MAX_RULES {
            return Err(INVALID_ROOT.into());
        }
        let mut rules = Vec::with_capacity(items.len());
        let mut sids = HashSet::with_capacity(items.len());
        for (index, item) in items.iter().enumerate() {
            let rule = parse_rule(item)
                .map_err(|error| RuleLoadError(format!("Rule index {index}: {error}")))?;
            if !sids.insert(rule.sid) {
                return Err(RuleLoadError(format!("Rule index {index}: Duplicate sid.")));
            }
            rules.push(rule);
        }
        rules.sort_unstable_by_key(|rule| (rule.priority, rule.sid));
        let mut stream_rule_count = 0;
        for rule in &mut rules {
            if rule.enabled && rule.scope == RuleScope::Stream {
                rule.stream_index = Some(stream_rule_count);
                stream_rule_count += 1;
            }
        }
        Ok(Self {
            rules,
            stream_rule_count,
        })
    }
}

fn parse_rule(item: &Value) -> Result<Rule, RuleLoadError> {
    let fields = item.as_object().ok_or("Rule must be an object.")?;
    for name in REQUIRED_FIELDS {
        if !fields.contains_key(name) {
            return Err(RuleLoadError(format!("Missing field: {name}")));
        }
    }
    if fields.keys().any(|key| {
        !REQUIRED_FIELDS.contains(&key.as_str()) && !matches!(key.as_str(), "src_port" | "dst_port")
    }) {
        return Err("Unknown rule field.".into());
    }

    let sid = integer(&fields["sid"], 1, i64::from(u32::MAX), "sid")? as u32;
    let priority = integer(
        &fields["priority"],
        i64::from(i32::MIN),
        i64::from(i32::MAX),
        "priority",
    )? as i32;
    let enabled = fields["enabled"]
        .as_bool()
        .ok_or("enabled must be boolean.")?;
    let action = match string_field(fields, "action", 5)? {
        "alert" => RuleAction::Alert,
        "drop" => RuleAction::Drop,
        "pass" => RuleAction::Pass,
        _ => return Err("Unsupported action.".into()),
    };
    let protocol = match string_field(fields, "protocol", 3)? {
        "tcp" => RuleProtocol::Tcp,
        "udp" => RuleProtocol::Udp,
        "any" => RuleProtocol::Any,
        _ => return Err("Unsupported protocol.".into()),
    };
    let scope = match string_field(fields, "scope", 6)? {
        "packet" => RuleScope::Packet,
        "stream" if matches!(protocol, RuleProtocol::Tcp) => RuleScope::Stream,
        _ => return Err("scope must be packet, or stream with tcp only.".into()),
    };
    let src_port = port(fields, "src_port")?;
    let dst_port = port(fields, "dst_port")?;
    let content = string_field(fields, "content", 4096)?;
    if !content.bytes().all(|byte| (0x20..=0x7e).contains(&byte)) {
        return Err("content must contain printable ASCII only.".into());
    }
    let message = string_field(fields, "message", 1024)?.to_owned();
    Ok(Rule {
        sid,
        enabled,
        priority,
        action,
        protocol,
        scope,
        src_port,
        dst_port,
        pattern: FinderRev::new(content.as_bytes()).into_owned(),
        message,
        stream_index: None,
    })
}

fn integer(value: &Value, min: i64, max: i64, field: &str) -> Result<i64, RuleLoadError> {
    value
        .as_i64()
        .filter(|number| (min..=max).contains(number))
        .ok_or_else(|| RuleLoadError(format!("{field} must be an integer in range.")))
}

fn port(fields: &Map<String, Value>, key: &str) -> Result<Option<u16>, RuleLoadError> {
    fields
        .get(key)
        .map(|value| integer(value, 0, i64::from(u16::MAX), key).map(|number| number as u16))
        .transpose()
}

fn string_field<'a>(
    fields: &'a Map<String, Value>,
    key: &str,
    max_bytes: usize,
) -> Result<&'a str, RuleLoadError> {
    let text = fields[key]
        .as_str()
        .ok_or_else(|| RuleLoadError(format!("{key} must be a string.")))?;
    if text.is_empty() || text.len() > max_bytes {
        return Err(RuleLoadError(format!("{key} length is outside its limit.")));
    }
    Ok(text)
}

// serde_json's Value deserializer accepts duplicate keys. Validate the input
// during deserialization so neither duplicate values nor deep objects are retained.
fn parse_json(source: &[u8]) -> Result<Value, RuleLoadError> {
    let source = normalize_signed_zero(source);
    let mut reader = serde_json::Deserializer::from_slice(&source);
    JsonSeed(0)
        .deserialize(&mut reader)
        .and_then(|value| {
            reader.end()?;
            Ok(value)
        })
        .map_err(|error| {
            let detail = error.to_string();
            if detail.starts_with(EXCESSIVE_DEPTH) {
                EXCESSIVE_DEPTH.into()
            } else if detail.starts_with(DUPLICATE_KEY) {
                DUPLICATE_KEY.into()
            } else {
                INVALID_JSON.into()
            }
        })
}

// The C++ loader treats JSON -0 as an integer, while serde_json keeps its float sign.
// Replace only standalone -0 tokens outside strings and preserve source offsets.
fn normalize_signed_zero(source: &[u8]) -> Cow<'_, [u8]> {
    let mut input = source.iter().enumerate();
    let mut quoted = false;
    let mut normalized = None;
    while let Some((index, &byte)) = input.next() {
        match byte {
            b'"' => quoted = !quoted,
            b'\\' if quoted => {
                input.next();
            }
            b'-' if !quoted
                && (index == 0
                    || matches!(
                        source[index - 1],
                        b' ' | b'\t' | b'\n' | b'\r' | b':' | b',' | b'['
                    ))
                && source.get(index + 1) == Some(&b'0')
                && source.get(index + 2).is_none_or(|&next| {
                    matches!(next, b' ' | b'\t' | b'\n' | b'\r' | b',' | b']' | b'}')
                }) =>
            {
                normalized.get_or_insert_with(|| source.to_vec())[index] = b' ';
            }
            _ => {}
        }
    }
    normalized.map_or(Cow::Borrowed(source), Cow::Owned)
}

#[derive(Clone, Copy)]
struct JsonSeed(usize);

impl JsonSeed {
    fn check_depth<E: de::Error>(self) -> Result<(), E> {
        if self.0 > MAX_JSON_DEPTH {
            return Err(E::custom(EXCESSIVE_DEPTH));
        }
        Ok(())
    }

    fn scalar<E: de::Error>(self, value: impl Into<Value>) -> Result<Value, E> {
        self.check_depth()?;
        Ok(value.into())
    }
}

impl<'de> DeserializeSeed<'de> for JsonSeed {
    type Value = Value;

    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for JsonSeed {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        self.scalar(Value::Null)
    }

    fn visit_bool<E: de::Error>(self, value: bool) -> Result<Value, E> {
        self.scalar(value)
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<Value, E> {
        self.scalar(value)
    }

    fn visit_string<E: de::Error>(self, value: String) -> Result<Value, E> {
        self.scalar(value)
    }

    fn visit_i64<E: de::Error>(self, value: i64) -> Result<Value, E> {
        self.scalar(value)
    }

    fn visit_u64<E: de::Error>(self, value: u64) -> Result<Value, E> {
        self.scalar(value)
    }

    fn visit_f64<E: de::Error>(self, value: f64) -> Result<Value, E> {
        self.scalar(Number::from_f64(value).ok_or_else(|| E::custom(INVALID_JSON))?)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut sequence: A) -> Result<Value, A::Error> {
        self.check_depth()?;
        let mut items = Vec::new();
        while let Some(item) = sequence.next_element_seed(Self(self.0 + 1))? {
            items.push(item);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut object: A) -> Result<Value, A::Error> {
        self.check_depth()?;
        let mut fields = Map::new();
        while let Some(key) = object.next_key::<String>()? {
            if self.0 == MAX_JSON_DEPTH {
                return Err(de::Error::custom(EXCESSIVE_DEPTH));
            }
            if fields.contains_key(&key) {
                return Err(de::Error::custom(DUPLICATE_KEY));
            }
            fields.insert(key, object.next_value_seed(Self(self.0 + 1))?);
        }
        Ok(Value::Object(fields))
    }
}
