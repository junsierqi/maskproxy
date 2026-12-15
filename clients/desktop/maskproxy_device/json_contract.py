"""Shared bounded strict JSON data contract, without HTTP, account or key dependencies."""

import json
import math

MAX_BODY = 8192


def _safe_json(value, depth=0):
    if depth > 16:
        raise ValueError
    if value is None or type(value) in (str, bool, int, float):
        if isinstance(value, str):
            value.encode("utf-8")  # Reject escaped lone surrogates too.
        elif type(value) is int and not -(2**63) <= value < 2**63:
            raise ValueError
        elif type(value) is float and not math.isfinite(value):
            raise ValueError
    elif type(value) is dict:
        for key, item in value.items():
            if not isinstance(key, str):
                raise ValueError
            key.encode("utf-8")
            _safe_json(item, depth + 1)
    elif type(value) is list:
        for item in value:
            _safe_json(item, depth + 1)
    else:
        raise ValueError


def _pairs(pairs):
    output = {}
    for key, value in pairs:
        if key in output:
            raise ValueError
        output[key] = value
    return output


def decode_json(raw, limit=MAX_BODY):
    if not isinstance(raw, bytes) or not 1 <= len(raw) <= limit:
        raise ValueError
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs)
    if not isinstance(value, dict):
        raise ValueError
    _safe_json(value)
    return value
