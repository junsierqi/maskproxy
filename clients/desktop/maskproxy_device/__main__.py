"""Run from repository root: python clients/desktop/maskproxy_device --help."""

import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from maskproxy_device.controller import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
