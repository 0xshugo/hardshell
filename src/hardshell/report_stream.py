"""Read a ``scan -f json`` report one finding at a time.

Weekly reports are over 100 MB and the watch unit is capped at 512 MB, so they must not be
loaded whole. Only one element of the top-level ``findings`` array is held at once. Every
value is decoded by :mod:`json` itself, and the whole document is still read and validated: a
truncated or malformed report raises ``ValueError`` as ``json.loads`` would.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from pathlib import Path

CHUNK_CHARS = 64 * 1024
# One finding is a few KB. A value that outgrows this is a damaged file, and giving up keeps
# it from being buffered whole while waiting for the value to end.
MAX_VALUE_CHARS = 8 * 1024 * 1024
_SPACE = re.compile(r"[ \t\n\r]*")  # JSON whitespace
# "1.", "1e" and "1e+" cut at a chunk boundary decode as 1, so a value is only accepted
# once more than that is buffered after it.
_LOOKAHEAD = 3


class _Reader:
    def __init__(self, handle, chunk_chars: int):
        self._handle = handle
        self._chunk = chunk_chars
        self._decoder = json.JSONDecoder()
        self._buffer = ""
        self._pos = 0
        self._eof = False

    def _fill(self) -> None:
        rest = self._buffer[self._pos :]
        if len(rest) > MAX_VALUE_CHARS:
            raise ValueError("report_value_too_large_or_malformed")
        # Grow with the unread part so a large value is not re-parsed once per chunk.
        data = self._handle.read(max(self._chunk, len(rest)))
        self._eof = not data
        self._buffer = rest + data
        self._pos = 0

    def peek(self) -> str:
        """The next non-whitespace character, or ``""`` at the end of the file."""
        while True:
            self._pos = _SPACE.match(self._buffer, self._pos).end()
            if self._pos < len(self._buffer):
                return self._buffer[self._pos]
            if self._eof:
                return ""
            self._fill()

    def take(self, expected: str) -> str:
        char = self.peek()
        if not char or char not in expected:
            raise ValueError("malformed_report")
        self._pos += 1
        return char

    def value(self):
        """Decode the next complete JSON value."""
        self.peek()
        while True:
            try:
                value, end = self._decoder.raw_decode(self._buffer, self._pos)
            except ValueError:
                if self._eof:
                    raise
            else:
                if self._eof or len(self._buffer) - end >= _LOOKAHEAD:
                    self._pos = end
                    return value
            self._fill()


def read_report[Sink](
    path: Path,
    new_sink: Callable[[], Sink],
    add: Callable[[Sink, object], None],
    *,
    chunk_chars: int = CHUNK_CHARS,
) -> tuple[dict | None, Sink]:
    """Stream ``path`` and return ``(header, sink)``.

    Each element of the top-level ``findings`` array goes to ``add(sink, element)``.
    ``header`` is the rest of the report (``None`` if the document is not an object);
    ``findings`` stays in it only when it is not an array.
    """
    sink = new_sink()
    with path.open(encoding="utf-8") as handle:
        reader = _Reader(handle, chunk_chars)
        if reader.peek() != "{":
            reader.value()  # nothing to stream, but invalid JSON still has to raise
            if reader.peek():
                raise ValueError("malformed_report")
            return None, sink
        reader.take("{")
        header: dict = {}
        more = reader.peek() != "}"
        if not more:
            reader.take("}")
        while more:
            if reader.peek() != '"':
                raise ValueError("malformed_report")
            key = reader.value()
            reader.take(":")
            if key == "findings":  # as in json.loads, a repeated key replaces the earlier one
                header.pop(key, None)
                sink = new_sink()
            if key == "findings" and reader.peek() == "[":
                reader.take("[")
                items = reader.peek() != "]"
                if not items:
                    reader.take("]")
                while items:
                    add(sink, reader.value())
                    items = reader.take(",]") == ","
            else:
                header[key] = reader.value()
            more = reader.take(",}") == ","
        if reader.peek():
            raise ValueError("malformed_report")
    return header, sink
