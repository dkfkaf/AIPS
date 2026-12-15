"""Shared C0 cases and the ordered B5 boundary."""
import json
import unittest

from jsonschema import Draft202012Validator

from tools import ai_protocol as ai
from tools.b5_infer import MODEL_VERSION
from tools.flow_feature_preflight import FEATURE_NAMES


def line(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n"


class ProtocolTest(unittest.TestCase):
    def setUp(self):
        self.base = json.loads((ai.PROTOCOL / "ai.examples.json").read_bytes())
        self.pending = ai.parse_request(line(self.base["request"]).encode())

    def test_shared_cases(self):
        Draft202012Validator.check_schema(ai.SCHEMA)
        schema = Draft202012Validator(ai.SCHEMA)
        for obj in self.base.values():
            schema.validate(obj)
        cases = json.loads((ai.PROTOCOL / "ai.cases.json").read_bytes())
        for kind, valid, name, old, new in cases:
            with self.subTest(name=name):
                original = line(self.base[kind])
                self.assertIn(old, original)
                frame = original.replace(old, new, 1).encode()
                args = (ai.parse_request, frame) if kind == "request" else (ai.parse_response, frame, self.pending)
                if valid:
                    args[0](*args[1:])
                else:
                    self.assertRaises(ValueError, *args)

    def test_b5_order_and_identifiers(self):
        self.assertEqual(ai.request_id(1, 1), self.pending["request_id"])
        for pair in [(0, 0), (1, 2**64), (True, 2)]:
            self.assertRaises(ValueError, ai.request_id, *pair)
        self.assertEqual(self.base["ok"]["model_version"], MODEL_VERSION)
        self.assertEqual(tuple(f["title"] for f in ai.FIELDS), tuple(FEATURE_NAMES))
        self.assertEqual(ai.model_input(self.pending), {
            "feature_schema": "Flow-v1",
            "features": [self.pending["features"][name] for name in FEATURE_NAMES],
        })
        self.assertEqual({m.value for m in ai.Mode}, {"off", "shadow", "alert"})

    def test_frame_size_encoding_and_single_line(self):
        raw = line(self.base["request"]).encode()
        limit = raw.rjust(ai.MAX_FRAME)
        self.assertEqual(ai.parse_request(limit), self.pending)
        for bad in (b" " + limit, raw[:-1], raw + raw, raw[:-1] + b"\r\n", b"\xff\n"):
            self.assertRaises(ValueError, ai.parse_request, bad)
