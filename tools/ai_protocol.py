"""C0 JSONL messages. Validate before passing the ordered feature vector to B5."""
from enum import Enum
import json
from pathlib import Path

from jsonschema import Draft202012Validator, validators
from jsonschema.exceptions import ValidationError

from tools.b5_infer import FEATURE_SCHEMA, _reject_nonfinite, _unique_object

MAX_FRAME = 16 * 1024
MAX_PENDING = 1024
TIMEOUT_MS = 100
PROTOCOL = Path(__file__).resolve().parents[1] / "protocol"
SCHEMA = json.loads((PROTOCOL / "ai.schema.json").read_bytes())
FIELDS = json.loads((PROTOCOL / "flow_features.schema.json").read_bytes())["prefixItems"]
CORRELATION = ("schema_version", "request_id", "flow_id", "snapshot_id", "feature_schema")

# JSON Schema also accepts 1.0 as an integer. The B5 and Rust counters require integer tokens.
_TYPES = Draft202012Validator.TYPE_CHECKER.redefine("integer", lambda _, value: type(value) is int)
_Validator = validators.extend(Draft202012Validator, type_checker=_TYPES)
_VALIDATORS = {name: _Validator({"$defs": SCHEMA["$defs"], "$ref": f"#/$defs/{name}"})
               for name in ("request", "ok", "error")}


class Mode(str, Enum):
    OFF = "off"
    SHADOW = "shadow"
    ALERT = "alert"


def request_id(session, sequence):
    if (type(session) is not int or type(sequence) is not int
            or not 0 <= session < 2**64 or not 1 <= sequence < 2**64):
        raise ValueError("invalid request ID components")
    return f"req-{session:016x}{sequence:016x}"


def _integer(token):
    if token == "-0":
        return -0.0
    return int(token)


def _decode(frame):
    if (len(frame) > MAX_FRAME or not frame.endswith(b"\n") or b"\n" in frame[:-1]
            or b"\r" in frame):
        raise ValueError("invalid AI frame")
    try:
        msg = json.loads(frame[:-1].decode("utf-8"), object_pairs_hook=_unique_object,
                         parse_int=_integer, parse_constant=_reject_nonfinite)
    except RecursionError:
        raise ValueError("invalid AI nesting") from None
    if not isinstance(msg, dict):
        raise ValueError("expected AI object")
    return msg


def _validate(msg, kind):
    try:
        _VALIDATORS[kind].validate(msg)
    except ValidationError:
        raise ValueError("invalid AI message") from None
    if msg["flow_id"].endswith("\n"):
        raise ValueError("invalid flow ID")


def parse_request(frame):
    msg = _decode(frame)
    _validate(msg, "request")
    return msg


def model_input(request):
    return {"feature_schema": FEATURE_SCHEMA,
            "features": [request["features"][field["title"]] for field in FIELDS]}


def parse_response(frame, pending):
    msg = _decode(frame)
    status = msg.get("status")
    if status not in ("ok", "error"):
        raise ValueError("invalid AI status")
    _validate(msg, status)
    if any(msg[key] != pending[key] for key in CORRELATION):
        raise ValueError("unmatched AI response")
    if status == "ok" and msg["suspicious"] != (msg["score"] >= msg["threshold"]):
        raise ValueError("inconsistent AI response")
    return msg
