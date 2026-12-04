"""Requester side of the ops request queue: what ``hardshell ops request|result`` do.

Runs as the bot (``orca-control``), no root. The spool root is 0710
root:hardshell-ops-req (search-only for the group), ``requests`` is 1730 (create only: no
listing, no removal of other files) and ``results`` is 2750. So the client only ever uses
direct paths below the spool: never list or probe readability of the spool or ``requests``.
"""

from __future__ import annotations

import json
import os
import stat
import time
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any

from hardshell.opsq.verbs import (
    MAX_REQUEST_BYTES,
    Request,
    encode_request,
    new_request_id,
    valid_request_id,
)

DEFAULT_SPOOL = Path("/var/spool/hardshell-ops")
MAX_RESULT_BYTES = 65_536


class ResultNotFoundError(LookupError):
    """No result yet (the runner has not processed the request, or the id is unknown)."""


class ClientError(RuntimeError):
    """The request could not be written."""


def submit_request(
    request: Request, spool_dir: Path = DEFAULT_SPOOL, *, now: datetime | None = None
) -> tuple[str, Path]:
    """Write ``<id>.json`` into the requests directory atomically; returns (id, path).

    The file is created under a dot-name and renamed into place, so the runner (which
    ignores dot-names) never sees a half-written request.
    """
    data = encode_request(request)
    if len(data) > MAX_REQUEST_BYTES:
        raise ClientError("request too large")
    requests = spool_dir / "requests"
    request_id = new_request_id(now)
    tmp = requests / f".{request_id}.tmp"
    final = requests / f"{request_id}.json"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        fd = os.open(tmp, flags, 0o600)
    except OSError as exc:
        raise ClientError(f"cannot create a request in {requests}: {exc.strerror}") from exc
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.rename(tmp, final)
    except OSError as exc:
        # Our own file in a sticky directory: we are allowed to remove it again.
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise ClientError(f"cannot write the request: {exc.strerror}") from exc
    return request_id, final


def read_result(request_id: str, spool_dir: Path = DEFAULT_SPOOL) -> dict[str, Any]:
    """Read ``results/<id>.json``. Raises ``ResultNotFoundError`` until it exists."""
    if not valid_request_id(request_id):
        raise ClientError("invalid request id")
    path = spool_dir / "results" / f"{request_id}.json"
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    try:
        fd = os.open(path, flags)
    except FileNotFoundError as exc:
        raise ResultNotFoundError(request_id) from exc
    except OSError as exc:
        raise ClientError(f"cannot read the result: {exc.strerror}") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_RESULT_BYTES:
            raise ClientError("result is not a regular file of sane size")
        with os.fdopen(fd, "rb", closefd=False) as handle:
            raw = handle.read(MAX_RESULT_BYTES + 1)
    finally:
        os.close(fd)
    try:
        data = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise ClientError("result is not valid JSON") from exc
    if not isinstance(data, dict):
        raise ClientError("result is not an object")
    return data


def wait_for_result(
    request_id: str,
    spool_dir: Path = DEFAULT_SPOOL,
    *,
    timeout: float,
    interval: float = 2.0,
    sleep: Callable[[float], None] = time.sleep,
    monotonic: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    """Poll for the result for up to ``timeout`` seconds."""
    deadline = monotonic() + timeout
    while True:
        try:
            return read_result(request_id, spool_dir)
        except ResultNotFoundError:
            if monotonic() >= deadline:
                raise
            sleep(interval)
