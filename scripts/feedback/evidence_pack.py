#!/usr/bin/env python3
"""Run hardshell.feedback.evidence_pack from this checkout (stdlib only, works under -I)."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from hardshell.feedback.evidence_pack import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
