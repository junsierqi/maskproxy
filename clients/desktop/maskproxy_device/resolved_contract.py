"""Pure typed resolved configured views; never process or cleanup authority.

The supported schema is intentionally exact. Callers must separately establish
trusted service ownership, observation consistency and durable lifecycle state.
"""

import json
import re

from .errors import ClientError

OBJECT = "/org/freedesktop/resolve1"
MAX_WIRE = 16384
MAX_VIEW = 131072
MAX_NODES = 8192
MANAGER = {
    "LLMNRHostname": "s",
    "LLMNR": "s",
    "MulticastDNS": "s",
    "DNSOverTLS": "s",
    "DNS": "a(iiay)",
    "DNSEx": "a(iiayqs)",
    "FallbackDNS": "a(iiay)",
    "FallbackDNSEx": "a(iiayqs)",
    "CurrentDNSServer": "(iiay)",
    "CurrentDNSServerEx": "(iiayqs)",
    "Domains": "a(isb)",
    "TransactionStatistics": "(tt)",
    "CacheStatistics": "(ttt)",
    "DNSSEC": "s",
    "DNSSECStatistics": "(tttt)",
    "DNSSECSupported": "b",
    "DNSSECNegativeTrustAnchors": "as",
    "DNSStubListener": "s",
    "ResolvConfMode": "s",
}
LINK = {
    "ScopesMask": "t",
    "DNS": "a(iay)",
    "DNSEx": "a(iayqs)",
    "CurrentDNSServer": "(iay)",
    "CurrentDNSServerEx": "(iayqs)",
    "Domains": "a(sb)",
    "DefaultRoute": "b",
    "LLMNR": "s",
    "MulticastDNS": "s",
    "DNSOverTLS": "s",
    "DNSSEC": "s",
    "DNSSECNegativeTrustAnchors": "as",
    "DNSSECSupported": "b",
}
VOLATILE = frozenset(
    {
        "CurrentDNSServer",
        "CurrentDNSServerEx",
        "TransactionStatistics",
        "CacheStatistics",
        "DNSSECStatistics",
    }
)
LIMITS = {"i": (-(2**31), 2**31), "y": (0, 256), "q": (0, 2**16), "t": (0, 2**64)}


def fail():
    raise ClientError(
        "invalid_resolved_state", "The resolver state could not be verified."
    ) from None


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            fail()
        result[key] = value
    return result


def _integer(text):
    if len(text) > 21:
        fail()
    return int(text)


def _invalid_constant(_value):
    fail()


def _load(raw, limit):
    if type(raw) is not bytes or not 1 <= len(raw) <= limit:
        fail()
    try:
        return json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_pairs,
            parse_int=_integer,
            parse_constant=_invalid_constant,
        )
    except (ValueError, UnicodeError, RecursionError, OverflowError):
        fail()


def _tree(signature):
    # Only module-owned fixed schema strings reach this parser.
    def parse(index):
        token = signature[index]
        if token in "sbiyqt":
            return token, index + 1
        if token == "a":
            child, end = parse(index + 1)
            return ("array", child), end
        children, index = [], index + 1
        while signature[index] != ")":
            child, index = parse(index)
            children.append(child)
        return ("tuple", children), index + 1

    return parse(0)[0]


TREES = {signature: _tree(signature) for signature in set(MANAGER.values()) | set(LINK.values())}


def _value(tree, value, budget):
    budget[0] -= 1
    if budget[0] < 0:
        fail()
    if type(tree) is tuple:
        kind, children = tree
        if type(value) is not list or len(value) > 256:
            fail()
        if kind == "array":
            for item in value:
                _value(children, item, budget)
        else:
            if len(value) != len(children):
                fail()
            for child, item in zip(children, value, strict=True):
                _value(child, item, budget)
    elif tree == "s":
        if type(value) is not str or len(value) > 4096 or "\0" in value:
            fail()
        try:
            size = len(value.encode("utf-8"))
            budget[1] -= size
            if size > 4096 or budget[1] < 0:
                fail()
        except UnicodeError:
            fail()
    elif tree == "b":
        if type(value) is not bool:
            fail()
    else:
        low, high = LIMITS[tree]
        if type(value) is not int or not low <= value < high:
            fail()


def _fields(fields, schema, budget, *, configured):
    expected = set(schema) - VOLATILE if configured else set(schema)
    if type(fields) is not dict or set(fields) != expected:
        fail()
    for name, item in fields.items():
        if type(item) is not dict or set(item) != {"type", "data"} or item["type"] != schema[name]:
            fail()
        _value(TREES[schema[name]], item["data"], budget)
    return {name: item for name, item in fields.items() if name not in VOLATILE}


def configured_properties(raw, kind):
    if type(kind) is not str or kind not in {"manager", "link"}:
        fail()
    value = _load(raw, MAX_WIRE)
    if (
        type(value) is not dict
        or set(value) != {"type", "data"}
        or value["type"] != "a{sv}"
        or type(value["data"]) is not list
        or len(value["data"]) != 1
    ):
        fail()
    return _fields(
        value["data"][0],
        MANAGER if kind == "manager" else LINK,
        [MAX_NODES, MAX_VIEW],
        configured=False,
    )


def _link(path):
    if type(path) is not str or len(path) > 64:
        fail()
    match = re.fullmatch(re.escape(OBJECT) + r"/link/_3([1-9])([0-9]{0,9})", path)
    if match is None or int(match[1] + match[2]) >= 2**31:
        fail()


def _view(value):
    if (
        type(value) is not dict
        or set(value) != {"v", "kind", "manager", "links", "stub"}
        or type(value["v"]) is not int
        or value["v"] != 1
        or value["kind"] != "resolved-configured-view"
        or type(value["links"]) is not dict
        or not 1 <= len(value["links"]) <= 64
    ):
        fail()
    budget = [MAX_NODES, MAX_VIEW]
    _fields(value["manager"], MANAGER, budget, configured=True)
    for path, fields in value["links"].items():
        _link(path)
        _fields(fields, LINK, budget, configured=True)
    stub = value["stub"]
    if (
        type(stub) is not dict
        or set(stub) != {"sha256", "uid", "gid", "mode"}
        or type(stub["sha256"]) is not str
        or re.fullmatch("[a-f0-9]{64}", stub["sha256"]) is None
        or type(stub["uid"]) is not int
        or not 0 < stub["uid"] < 2**32
        or type(stub["gid"]) is not int
        or not 0 <= stub["gid"] < 2**32
        or type(stub["mode"]) is not int
        or not 0 <= stub["mode"] <= 0o777
        or stub["mode"] & 0o133
        or not stub["mode"] & 0o400
    ):
        fail()


def encode_view(value):
    _view(value)
    raw = json.dumps(
        value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode("ascii")
    if len(raw) > MAX_VIEW:
        fail()
    return raw


def decode_view(raw):
    value = _load(raw, MAX_VIEW)
    _view(value)
    # Also bound the canonical form; escape expansion may exceed the input size.
    encode_view(value)
    return value


def configured_view(manager, links, stub):
    return decode_view(
        encode_view(
            dict(v=1, kind="resolved-configured-view", manager=manager, links=links, stub=stub)
        )
    )
