"""hardshell — VPS security hardening tool."""

import time

__version__ = "0.1.0"

# Monotonic reading taken when the package is first imported, i.e. at process start for
# ``python -m hardshell``. ``watch`` measures its own run time from here (watch_deadline).
PROCESS_STARTED = time.monotonic()
