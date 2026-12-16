"""The shared ops Stop Switch, as the filer, evidence pack and release prep check it.

``STOP_FILE`` is always checked. ``HARDSHELL_OPS_STOP_FILE`` (and an explicit ``extra``) can
only add another file to check; nothing can replace or remove the shared one.
"""

from __future__ import annotations

import os
from pathlib import Path

STOP_FILE = Path("/etc/aoifuture/hardshell-ops.STOP")
STOP_ENV = "HARDSHELL_OPS_STOP_FILE"
# Exit status of a run that did nothing because the Stop Switch is engaged (as the filer).
EXIT_STOPPED = 4


def stop_files(extra: Path | None = None) -> tuple[Path, ...]:
    paths = [STOP_FILE]
    if os.environ.get(STOP_ENV):
        paths.append(Path(os.environ[STOP_ENV]))
    if extra is not None:
        paths.append(extra)
    return tuple(paths)


def stop_engaged(extra: Path | None = None) -> bool:
    """True if any stop file exists, or cannot be inspected (fail closed)."""
    for path in stop_files(extra):
        try:
            os.lstat(path)
        except FileNotFoundError:
            continue
        except OSError:
            return True
        return True
    return False
