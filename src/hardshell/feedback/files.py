"""File helpers shared by the feedback tools: no production writes, atomic 0600 output."""

from __future__ import annotations

import fcntl
import json
import os
import re
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

JST = timezone(timedelta(hours=9))

# Same list as scripts/rsi/score_report.py: these tools never write under production paths.
PRODUCTION_PREFIXES = (
    "/var/lib/hardshell-shared",
    "/var/spool/hardshell-ops",
    "/home/shugo/hardshell",
    "/etc",
    "/usr",
    "/boot",
)
DEFAULT_HOME = Path(os.environ.get("HOME", "/nonexistent")) / "feedback"
MAX_INPUT_BYTES = 64 * 1024 * 1024


# An absolute path token: a "/" that does not continue a word, URL or relative path.
_ABS_PATH = re.compile(r"(?<![\w./:~-])/[^\s'\"<>|,;)\]}]+")


def scrub_paths(text: object) -> str:
    """``text`` with absolute (host-local) paths replaced by ``<path>``.

    Everything these tools print goes into a run log that may be passed on, so a message must
    never carry a host path (an ``OSError`` names its file, for example).
    """
    return _ABS_PATH.sub("<path>", str(text))


def check_out_path(path: Path) -> Path:
    resolved = path.expanduser().resolve()
    for prefix in PRODUCTION_PREFIXES:
        if resolved == Path(prefix) or resolved.is_relative_to(prefix):
            raise ValueError(f"refusing to write under production path {prefix}")
    return resolved


def write_atomic(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    temporary = path.parent / f".{path.name}.{os.getpid()}.tmp"
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.replace(temporary, path)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    write_atomic(
        path, "".join(json.dumps(r, ensure_ascii=False, sort_keys=True) + "\n" for r in rows)
    )


def read_json(path: Path) -> Any:
    with path.open("rb") as handle:
        data = handle.read(MAX_INPUT_BYTES + 1)
    if len(data) > MAX_INPUT_BYTES:
        raise ValueError(f"{path.name} is larger than {MAX_INPUT_BYTES} bytes")
    return json.loads(data)


def read_jsonl(path: Path) -> list[Any]:
    if not path.exists():
        return []
    with path.open("rb") as handle:
        data = handle.read(MAX_INPUT_BYTES + 1)
    if len(data) > MAX_INPUT_BYTES:
        raise ValueError(f"{path.name} is larger than {MAX_INPUT_BYTES} bytes")
    return [json.loads(line) for line in data.decode("utf-8").splitlines() if line.strip()]


@contextmanager
def locked(path: Path) -> Iterator[None]:
    """Exclusive lock next to ``path`` so the generator and the filer never interleave."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    descriptor = os.open(path.parent / f".{path.name}.lock", os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        yield
    finally:
        os.close(descriptor)


def parse_time(value: Any) -> datetime:
    if not isinstance(value, str):
        raise ValueError("time is not a string")
    moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if moment.tzinfo is None:
        raise ValueError("time has no zone")
    return moment.astimezone(UTC)


def iso(moment: datetime) -> str:
    return moment.astimezone(UTC).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def jst_date(moment: datetime) -> str:
    return moment.astimezone(JST).date().isoformat()
