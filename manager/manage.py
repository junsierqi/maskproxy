"""Management CLI; runtime paths are configured before Django initializes."""

import os
import re
import sys
from pathlib import Path


def load_environment(path):
    path = Path(path).resolve()
    info = path.stat()
    if info.st_size > 8192 or (
        os.name != "nt" and (info.st_uid != os.geteuid() or info.st_mode & 0o077)
    ):
        raise ValueError("Runtime environment file must be small and owner-only")
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        name, separator, value = line.partition("=")
        if not separator or not re.fullmatch(r"MASKPROXY_[A-Z0-9_]+", name) or "\0" in value:
            raise ValueError("Use literal MASKPROXY_NAME=value lines, without shell commands")
        os.environ.setdefault(name, value)


def main():
    if "--env-file" in sys.argv:
        index = sys.argv.index("--env-file")
        if index + 1 >= len(sys.argv):
            raise SystemExit("--env-file requires a path")
        try:
            load_environment(sys.argv[index + 1])
        except (OSError, ValueError) as error:
            raise SystemExit(f"Cannot load runtime environment: {error}") from error
        del sys.argv[index : index + 2]
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "maskproxy_manager.settings")
    # These are serve-command options, consumed there after settings initialization.
    if len(sys.argv) > 1 and sys.argv[1] == "serve":
        for flag, variable in [
            ("--db", "MASKPROXY_DATABASE"),
            ("--web-root", "MASKPROXY_WEB_ROOT"),
        ]:
            if flag in sys.argv:
                index = sys.argv.index(flag)
                if index + 1 < len(sys.argv):
                    os.environ[variable] = sys.argv[index + 1]
        if "--api-only" in sys.argv:
            os.environ["MASKPROXY_API_ONLY"] = "1"
    from django.core.management import execute_from_command_line

    execute_from_command_line(sys.argv)


if __name__ == "__main__":
    main()
