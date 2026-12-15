"""Bounded durable import intent; no hardware, network, or automatic key creation."""

import hashlib
import os
import re
from dataclasses import asdict, dataclass, field
from types import SimpleNamespace

from .authorization import AuthorizationSession, Binding, label_valid
from .keys import fingerprint
from .origin import ControlOrigin
from .private_storage import dpapi
from .private_store import (
    APPLICATION_ID as APPLICATION_ID,
)
from .private_store import (
    MAX_PAYLOAD as MAX_PAYLOAD,
)
from .private_store import (
    SCHEMA as SCHEMA,
)
from .private_store import (
    _PrivateStore as _PrivateStore,
)
from .private_store import (
    fail as fail,
)
from .profiles import Profile, parse_profile
from .transport import ControlClient, decode_json

PROTECTION = "windows-tpm" if os.name == "nt" else "linux-tpm2"
UNCHANGED = object()


def identity_for(origin, device_id):
    canonical = ControlOrigin.parse(origin.value if isinstance(origin, ControlOrigin) else origin)
    if not isinstance(device_id, str) or not re.fullmatch(r"[a-f0-9]{32}", device_id):
        fail()
    identity = hashlib.sha256(
        b"maskproxy-desktop-state-v1\0" + canonical.value.encode() + b"\0" + device_id.encode()
    ).hexdigest()
    return canonical, identity


@dataclass(frozen=True, slots=True)
class StoredState:
    identity: str
    revision: int
    origin: ControlOrigin
    alias: str
    profile: Profile = field(repr=False)
    ca_pem: str | None = field(repr=False)
    public_key_pem: str
    key_protection: str
    binding: Binding | None
    fresh: bool = False


class StateStore(_PrivateStore):
    def _decode(self, identity, revision, data, *, fresh=False):
        try:
            if not isinstance(data, bytes) or not 0 < len(data) <= MAX_PAYLOAD:
                fail()
            raw = dpapi(data, identity.encode(), decrypt=True) if os.name == "nt" else data
            payload = decode_json(raw, limit=MAX_PAYLOAD)
            if (
                set(payload)
                != {
                    "v",
                    "revision",
                    "origin",
                    "profile",
                    "ca_pem",
                    "public_key",
                    "key_protection",
                    "binding",
                }
                or type(payload["v"]) is not int
                or payload["v"] != 1
            ):
                fail()
            if (
                type(revision) is not int
                or not 0 <= revision < 2**63
                or payload["revision"] != revision
                or type(payload["revision"]) is not int
            ):
                fail()
            profile = parse_profile(payload["profile"].encode("ascii"))
            origin, expected = identity_for(payload["origin"], profile.device_id)
            if identity != expected:
                fail()
            control = ControlClient(origin, ca_pem=payload["ca_pem"])
            pem, protection, value = (
                payload["public_key"],
                payload["key_protection"],
                payload["binding"],
            )
            if not isinstance(pem, str) or not isinstance(protection, str):
                fail()
            binding = Binding(**value) if value is not None else None
            if pem:
                if protection != PROTECTION:
                    fail()
                signer = SimpleNamespace(public_key_pem=pem, key_protection=protection)
                AuthorizationSession(profile, signer, None, binding=binding)
                if binding is not None and (
                    not label_valid(binding.label)
                    or binding.platform != ("windows" if os.name == "nt" else "linux")
                    or binding.key_protection != protection
                ):
                    fail()
            elif protection or binding is not None:
                fail()
            return StoredState(
                identity,
                revision,
                origin,
                "maskproxy-device-v1-" + identity,
                profile,
                control.ca_pem,
                pem,
                protection,
                binding,
                fresh,
            )
        except (ValueError, TypeError, KeyError, AttributeError, UnicodeError):
            fail()

    def load(self, identity):
        if not isinstance(identity, str) or not re.fullmatch(r"[a-f0-9]{64}", identity):
            fail()
        with self._connection() as connection:
            row = connection.execute(
                "SELECT revision,payload FROM profiles WHERE identity=?", (identity,)
            ).fetchone()
            if row is None:
                fail("state_missing")
            return self._decode(identity, *row)

    def import_profile(self, profile, origin, *, ca_pem=None):
        if not isinstance(profile, Profile):
            fail()
        # Reparse rather than trust a manually instantiated Profile object.
        profile = parse_profile(profile.configuration().encode("ascii"))
        control = ControlClient(origin, ca_pem=ca_pem)
        origin, identity = identity_for(control.origin, profile.device_id)
        configuration = profile.configuration()
        with self._connection() as connection:
            row = connection.execute(
                "SELECT revision,payload FROM profiles WHERE identity=?", (identity,)
            ).fetchone()
            if row:
                state = self._decode(identity, *row)
                if state.profile.configuration() != configuration or state.ca_pem != control.ca_pem:
                    fail("profile_changed")
                return state
            if connection.execute("SELECT COUNT(*) FROM profiles").fetchone()[0] >= 128:
                fail("state_capacity")
            payload = dict(
                v=1,
                revision=0,
                origin=origin.value,
                profile=configuration,
                ca_pem=control.ca_pem,
                public_key="",
                key_protection="",
                binding=None,
            )
            blob = self._encode(identity, payload)
            connection.execute("INSERT INTO profiles VALUES (?,0,?)", (identity, blob))
            result = self._decode(identity, 0, blob, fresh=True)
        # fresh is returned only after durable commit. Lost replies leave the
        # same pending alias; load never grants permission to create another key.
        return result

    def update(self, state, *, public_key_pem=None, binding=UNCHANGED):
        if not isinstance(state, StoredState):
            fail()
        with self._connection() as connection:
            row = connection.execute(
                "SELECT revision,payload FROM profiles WHERE identity=?", (state.identity,)
            ).fetchone()
            if row is None or row[0] != state.revision:
                fail("state_conflict")
            current = self._decode(state.identity, *row)
            # Treat caller snapshots as untrusted: only revision/identity select
            # the authoritative stored value; do not serialize caller secrets.
            pem = current.public_key_pem if public_key_pem is None else public_key_pem
            if not pem or (
                current.public_key_pem and fingerprint(pem) != fingerprint(current.public_key_pem)
            ):
                fail()
            payload = dict(
                v=1,
                revision=current.revision + 1,
                origin=current.origin.value,
                profile=current.profile.configuration(),
                ca_pem=current.ca_pem,
                public_key=pem,
                key_protection=PROTECTION,
                binding=asdict(current.binding if binding is UNCHANGED else binding)
                if (current.binding if binding is UNCHANGED else binding) is not None
                else None,
            )
            blob = self._encode(state.identity, payload)
            result = self._decode(state.identity, current.revision + 1, blob)
            if (
                connection.execute(
                    "UPDATE profiles SET revision=?,payload=? WHERE identity=? AND revision=?",
                    (result.revision, blob, state.identity, current.revision),
                ).rowcount
                != 1
            ):
                fail("state_conflict")
        return result
