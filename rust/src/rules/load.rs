//! Read and validate rule files before packet inspection starts.

use std::borrow::Cow;
use std::collections::HashSet;
use std::fmt;
use std::fs::File;
use std::io::Read;
use std::num::NonZeroU32;
use std::path::Path;

use memchr::memmem::FinderRev;
use serde::de::value::{Error as ValueError, StrDeserializer};
use serde::de::{self, DeserializeOwned, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};

use super::{Rule, RuleProtocol, RuleScope, RuleSet};

const MAX_FILE_BYTES: usize = 1_048_576;
const MAX_RULES: usize = 1024;
const MAX_JSON_DEPTH: usize = 8;
const INVALID_JSON: &str = "Invalid JSON syntax, type, encoding or numeric range.";
const INVALID_ROOT: &str = "Expected one rules array with at most 1024 entries.";
const EXCESSIVE_DEPTH: &str = "JSON nesting exceeds depth 8.";
const DUPLICATE_KEY: &str = "Duplicate JSON object key.";
const INVALID_SCOPE: &str = "scope must be packet, or stream with tcp only.";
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
        let items = root
            .as_object()
            .filter(|fields| fields.len() == 1)
            .and_then(|fields| fields.get("rules")?.as_array())
            .filter(|items| items.len() <= MAX_RULES)
            .ok_or(INVALID_ROOT)?;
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

    // Validate in a fixed order so the first error is independent of JSON key order.
    let sid = integer::<NonZeroU32>(&fields["sid"], "sid")?.get();
    let priority: i32 = integer(&fields["priority"], "priority")?;
    let enabled = fields["enabled"]
        .as_bool()
        .ok_or("enabled must be boolean.")?;
    let text = |key, limit| string_field(fields, key, limit);
    let action = variant(text("action", 5)?, "Unsupported action.")?;
    let protocol = variant(text("protocol", 3)?, "Unsupported protocol.")?;
    let scope = variant(text("scope", 6)?, INVALID_SCOPE)?;
    if scope == RuleScope::Stream && !matches!(protocol, RuleProtocol::Tcp) {
        return Err(INVALID_SCOPE.into());
    }
    let port = |key: &str| match fields.get(key) {
        Some(value) => integer::<u16>(value, key).map(Some),
        None => Ok(None),
    };
    let src_port = port("src_port")?;
    let dst_port = port("dst_port")?;
    let content = text("content", 4096)?;
    if !content.bytes().all(|byte| (0x20..=0x7e).contains(&byte)) {
        return Err("content must contain printable ASCII only.".into());
    }
    let message = text("message", 1024)?.to_owned();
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

fn integer<T: DeserializeOwned>(value: &Value, field: &str) -> Result<T, RuleLoadError> {
    T::deserialize(value)
        .map_err(|_| RuleLoadError(format!("{field} must be an integer in range.")))
}

fn variant<T: DeserializeOwned>(text: &str, error: &str) -> Result<T, RuleLoadError> {
    T::deserialize(StrDeserializer::<ValueError>::new(text)).map_err(|_| error.into())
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
    let value = JsonSeed(0).deserialize(&mut reader).map_err(|error| {
        let detail = error.to_string();
        [EXCESSIVE_DEPTH, DUPLICATE_KEY]
            .into_iter()
            .find(|message| detail.starts_with(message))
            .unwrap_or(INVALID_JSON)
    })?;
    reader.end().map_err(|_| INVALID_JSON)?;
    Ok(value)
}

// The C++ loader treats JSON -0 as an integer, while serde_json keeps its float sign.
// Replace only standalone -0 tokens outside strings and preserve source offsets.
fn normalize_signed_zero(source: &[u8]) -> Cow<'_, [u8]> {
    let mut input = source.iter().enumerate();
    let mut quoted = false;
    let mut normalized = Cow::Borrowed(source);
    while let Some((index, &byte)) = input.next() {
        match byte {
            b'"' => quoted = !quoted,
            b'\\' if quoted => {
                input.next();
            }
            b'-' if !quoted
                && source.get(index + 1) == Some(&b'0')
                && source[..index]
                    .last()
                    .is_none_or(|b| b" \t\n\r:,[".contains(b))
                && source
                    .get(index + 2)
                    .is_none_or(|b| b" \t\n\r,]}".contains(b)) =>
            {
                normalized.to_mut()[index] = b' ';
            }
            _ => {}
        }
    }
    normalized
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
