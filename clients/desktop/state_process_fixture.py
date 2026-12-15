"""Test-only process/SQLite crash boundaries; private profile enters stdin only."""

import json
import os
import sqlite3
import sys
from dataclasses import replace

from maskproxy_device.errors import ClientError
from maskproxy_device.profiles import parse_profile
from maskproxy_device.state import StateStore


def main():
    request = json.load(sys.stdin)
    store = StateStore(request["directory"])
    if request["operation"] == "cas":
        state = store.load(request["identity"])
        try:
            updated = store.update(
                replace(state, revision=request["revision"]),
                public_key_pem=request["public_key"],
            )
            print(json.dumps(dict(updated=True, revision=updated.revision)), flush=True)
        except ClientError as error:
            print(json.dumps(dict(updated=False, code=error.code)), flush=True)
        return
    if request["operation"] == "rollback":
        connection = sqlite3.connect(store.path)
        connection.execute("BEGIN IMMEDIATE")
        connection.execute("DELETE FROM profiles")
        os._exit(19)
    state = store.import_profile(parse_profile(request["profile"].encode()), request["origin"])
    print(
        json.dumps(dict(identity=state.identity, fresh=state.fresh, revision=state.revision)),
        flush=True,
    )
    if request["operation"] == "committed-crash":
        os._exit(19)


if __name__ == "__main__":
    main()
