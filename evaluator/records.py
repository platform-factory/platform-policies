"""Strict v1 readers shared by evidence producers and policy consumers."""

import hashlib
import json
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path

import yaml
from jsonschema import Draft202012Validator, FormatChecker

ROOT = Path(__file__).resolve().parent.parent
VERSION = "1.0.0"


def canonical(value):
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), allow_nan=False, ensure_ascii=True
    ).encode()


def digest(value):
    return "sha256:" + hashlib.sha256(canonical(value)).hexdigest()


def _unique(pairs):
    obj = {}
    for key, value in pairs:
        if not isinstance(key, str) or key in obj:
            raise ValueError("duplicate or non-string key")
        obj[key] = value
    return obj


class StrictLoader(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        return _unique(self.construct_pairs(node, deep=deep))

    def compose_node(self, parent, index):
        if self.check_event(yaml.AliasEvent):
            raise ValueError("aliases forbidden")
        return super().compose_node(parent, index)


def loads(data, *, authored=False):
    if len(data) > 2_000_000:
        raise ValueError("record too large")
    obj = (
        yaml.load(data, Loader=StrictLoader)
        if authored
        else json.loads(data, object_pairs_hook=_unique)
    )
    canonical(obj)
    return obj


@lru_cache(maxsize=5)
def validator(kind):
    if kind not in ("policy", "request", "evidence", "exception", "result"):
        raise ValueError("unsupported contract")
    schema = loads((ROOT / "schemas/v1" / (kind + ".json")).read_bytes())
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema, format_checker=FormatChecker())


def validate(kind, value):
    canonical(value)
    validator(kind).validate(value)
    return value


def instant(value):
    if not value.endswith("Z"):
        raise ValueError("UTC time required")
    return datetime.fromisoformat(value)


def utc(value):
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")
