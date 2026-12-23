"""runtime-eol scanner: Node.js runtimes on the host that are behind or end-of-life.

No other scanner covers the ``node`` binary itself (SOC report ``soc-autoremediation-20261213``
§2-3): trivy rootfs reads ``package.json`` / lockfiles only, NodeSource's deb is not matched
against Ubuntu advisories, and runner / nvm / brew / IDE copies are plain files.

- **Inventory**: ``find <roots> -xdev -type f -name node -perm -u+x``, pruning container
  storage (image layers are trivy-image's job) and pseudo filesystems. Any local user can
  create such files, so binaries are taken one per file owner in turn (root first).
- **Version**: read, never executed (the scan runs as root and these binaries may be writable
  by their users): ``<prefix>/include/node/node_version.h`` when present, else the release URL
  that every release build embeds (``nodejs.org/download/release/vX.Y.Z``).
- **Release data**: ``nodejs.org/dist/index.json`` (``security`` flag per release) and
  ``endoflife.date/api/nodejs.json`` (EOL date per major), cached for a day. Offline, a stale
  cache is used; with no data at all the scanner fails open: no findings, and the reason is
  recorded in ``scanner_evidence["runtime-eol"]``.
- **Limits**: at most ``MAX_BINARIES`` binaries, ``MAX_BINARY_BYTES`` of each and
  ``READ_BUDGET_SECONDS`` for all reads. Whatever a limit (or a timed-out walk) leaves out is
  listed in the evidence and raises ``ScanIncompleteError``: the findings stay in the report and the
  scanner is recorded as failed.
- **Parts not searched**: a root that is missing or not fully readable, and disk file systems no
  root covers, are listed in ``not_searched`` and make the coverage ``partial``; the scan itself
  does not fail. ``/snap``, ``/boot``, container storage and memory file systems are not listed.
- **Findings**: ``RUNTIME-NODE-EOL`` (critical) when the major line is past its EOL date,
  otherwise ``RUNTIME-NODE-OUTDATED`` (high) when the binary is older than the newest security
  release of its major line. ``location`` is the binary path, ``metadata.owner`` says who
  updates it (runner / nvm / brew / apt / ide / user / unknown).
"""

from __future__ import annotations

import asyncio
import errno
import json
import os
import re
import stat
import subprocess
import time
from dataclasses import dataclass
from datetime import UTC, date, datetime
from pathlib import Path

import httpx

from hardshell.config import ScanConfig
from hardshell.models import Finding, Severity
from hardshell.scanners.base import ScanIncompleteError

INDEX_URL = "https://nodejs.org/dist/index.json"
EOL_URL = "https://endoflife.date/api/nodejs.json"
CACHE_TTL_SECONDS = 24 * 3600
FETCH_TIMEOUT_SECONDS = 20.0
MAX_BINARIES = 1000
# Release binaries are 100-130 MB; a larger file is searched up to here and reported as truncated.
MAX_BINARY_BYTES = 512 * 1024 * 1024
READ_BUDGET_SECONDS = 600.0  # all binaries together
MAX_HEADER_BYTES = 64 * 1024
SUBUID_MIN = 100_000  # subordinate uids share one turn: one user can own files as many of them
EVIDENCE_SAMPLE = 20
# Container storage holds image layers (trivy-image covers images); the rest are not files.
PRUNE = (
    "/proc",
    "/sys",
    "/dev",
    "/run",
    "/var/lib/docker",
    "/var/lib/containerd",
    "/snap",
)
MOUNTINFO = Path("/proc/self/mountinfo")
# File systems that hold no installed programs of the host: made by the kernel, kept in memory, or
# container layers and read-only images. ``find -xdev`` does not enter one that is mounted below a
# root, so every other type, also an unknown one, counts as a part that was not searched.
NOT_DISK_FILESYSTEMS = frozenset(
    "autofs binfmt_misc bpf cgroup cgroup2 configfs debugfs devpts devtmpfs efivarfs fuse.lxcfs "
    "fusectl hugetlbfs mqueue nfsd nsfs overlay proc pstore ramfs "
    "rpc_pipefs securityfs selinuxfs squashfs sysfs tmpfs tracefs".split()
)
_VERSION = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)$")
# Bounded digit runs: int() raises on thousands of digits, and the files are untrusted.
_RELEASE_URL = re.compile(rb"nodejs\.org/download/release/v(\d{1,4}\.\d{1,4}\.\d{1,4})")
_HEADER_DEFINE = re.compile(r"#define\s+NODE_(MAJOR|MINOR|PATCH)_VERSION\s+(\d{1,4})\b")
_CHUNK = 4 * 1024 * 1024


def parse_version(text: str) -> tuple[int, int, int] | None:
    m = _VERSION.match(text.strip())
    return (int(m.group(1)), int(m.group(2)), int(m.group(3))) if m else None


def _fmt(version: tuple[int, int, int]) -> str:
    return ".".join(map(str, version))


# --- release data --------------------------------------------------------------------------


@dataclass(frozen=True)
class MajorLine:
    latest: tuple[int, int, int] | None  # newest release of the line
    latest_security: tuple[int, int, int] | None  # newest release flagged security
    eol: date | None


class ReleaseData:
    """Node.js release facts per major line, from index.json and endoflife.date."""

    def __init__(self, index: list[dict] | None, eol: list[dict] | None):
        self.lines: dict[int, dict[str, object]] = {}
        for entry in index or []:
            if not isinstance(entry, dict):
                continue
            ver = parse_version(str(entry.get("version", "")))
            if ver is None:
                continue
            line = self.lines.setdefault(ver[0], {"latest": None, "security": None, "eol": None})
            if line["latest"] is None or ver > line["latest"]:  # type: ignore[operator]
                line["latest"] = ver
            if entry.get("security") is True and (
                line["security"] is None or ver > line["security"]  # type: ignore[operator]
            ):
                line["security"] = ver
        for cycle in eol or []:
            if not isinstance(cycle, dict):
                continue
            try:
                major = int(str(cycle.get("cycle")))
            except ValueError:
                continue
            raw = cycle.get("eol")
            eol_date: date | None = None
            if isinstance(raw, str):
                try:
                    eol_date = date.fromisoformat(raw)
                except ValueError:
                    eol_date = None
            line = self.lines.setdefault(major, {"latest": None, "security": None, "eol": None})
            line["eol"] = eol_date
        self.has_index = bool(index)
        self.has_eol = bool(eol)

    def line(self, major: int) -> MajorLine:
        raw = self.lines.get(major, {})
        return MajorLine(raw.get("latest"), raw.get("security"), raw.get("eol"))  # type: ignore[arg-type]


def _read_cache(path: Path, max_age: float | None) -> list | None:
    try:
        if max_age is not None and time.time() - path.stat().st_mtime > max_age:
            return None
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, list) else None


def _write_cache(path: Path, data: list) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data), encoding="utf-8")
        tmp.replace(path)
    except OSError:
        pass  # a read-only cache only costs a refetch


async def _fetch_list(client: httpx.AsyncClient, url: str) -> list | None:
    try:
        resp = await client.get(url, timeout=FETCH_TIMEOUT_SECONDS)
        resp.raise_for_status()
        data = resp.json()
    except (httpx.HTTPError, ValueError):
        return None
    return data if isinstance(data, list) and data else None


async def load_release_data(
    cache_dir: Path, client: httpx.AsyncClient | None = None
) -> tuple[ReleaseData, dict[str, str]]:
    """Fresh cache, else the network, else a stale cache. Returns the data and its sources."""
    sources: dict[str, str] = {}
    lists: dict[str, list | None] = {}
    own = client is None
    client = client or httpx.AsyncClient(headers={"User-Agent": "hardshell-runtime-eol"})
    try:
        for name, url in (("index", INDEX_URL), ("eol", EOL_URL)):
            path = cache_dir / f"node-{name}.json"
            data = _read_cache(path, CACHE_TTL_SECONDS)
            if data is not None:
                sources[name] = "cache"
            else:
                data = await _fetch_list(client, url)
                if data is not None:
                    _write_cache(path, data)
                    sources[name] = "network"
                else:
                    data = _read_cache(path, None)
                    sources[name] = "stale_cache" if data is not None else "unavailable"
            lists[name] = data
    finally:
        if own:
            await client.aclose()
    return ReleaseData(lists["index"], lists["eol"]), sources


# --- inventory -----------------------------------------------------------------------------


def _by_owner(paths: set[Path]) -> list[Path]:
    """Read order: one binary per file owner in turn, root first.

    Whatever a limit cuts off then comes from the owner with the most files, so one user's
    files cannot push another's out.
    """
    groups: dict[int, list[Path]] = {}
    for path in sorted(paths):
        try:
            uid = min(path.lstat().st_uid, SUBUID_MIN)
        except OSError:
            uid = SUBUID_MIN
        groups.setdefault(uid, []).append(path)
    turns = [(turn, uid, path) for uid, group in groups.items() for turn, path in enumerate(group)]
    return [path for _, _, path in sorted(turns)]


def find_node_binaries(
    roots: list[str],
    timeout: int,
    timed_out: list[str] | None = None,
    dropped: list[str] | None = None,
    not_searched: list[str] | None = None,
) -> list[Path]:
    """Regular executable files named ``node`` (symlinks are skipped: their target is found).

    A root whose walk hits ``timeout`` is appended to ``timed_out``: what it returned is only
    part of that root, and the caller must not report the inventory as complete. The same
    holds for the paths over ``MAX_BINARIES``, which are appended to ``dropped``. A root that is
    not there or that ``find`` could not read in full is appended to ``not_searched``.
    """
    missed: list[str] = []
    prune: list[str] = []
    for p in PRUNE:
        prune += ["-path", p, "-o"]
    found: list[Path] = []
    for root in roots:
        if not Path(root).is_dir():
            missed.append(root)
            continue
        cmd = [
            "find",
            root,
            "-xdev",
            "(",
            *prune[:-1],
            ")",
            "-prune",
            "-o",
            "-type",
            "f",
            "-name",
            "node",
            "-perm",
            "-u+x",
            "-print0",
        ]
        try:
            run = subprocess.run(
                cmd,
                capture_output=True,
                timeout=timeout,
                check=False,
                env={**os.environ, "LC_ALL": "C"},
            )
            out = run.stdout
            # A file that vanished during the walk is not a part that was left out.
            problems = [
                line
                for line in run.stderr.splitlines()
                if line.strip() and not line.endswith(b"No such file or directory")
            ]
            if problems or (run.returncode and not run.stderr.strip()):
                missed.append(root)
        except subprocess.TimeoutExpired as exc:
            out = exc.stdout or b""
            if timed_out is not None:
                timed_out.append(root)
        for raw in out.split(b"\0"):
            if raw:
                found.append(Path(raw.decode(errors="replace")))
    ordered = _by_owner(set(found))
    if dropped is not None:
        dropped.extend(str(p) for p in ordered[MAX_BINARIES:])
    if not_searched is not None:
        not_searched.extend(missed)
    return ordered[:MAX_BINARIES]


def host_parts_left_out(roots: list[str]) -> list[str]:
    """Parts of the host that a walk of ``roots`` does not enter; empty when it covers the host.

    These are the host itself when ``/`` is not a root, and other file systems, on a disk or on
    the network.
    """
    searched = {os.path.realpath(root) for root in roots}
    if "/" not in searched:
        return ["/"]
    skipped = (*PRUNE, "/boot")
    left_out = set()
    try:
        mounts = MOUNTINFO.read_text(errors="replace").splitlines()
    except OSError:
        mounts = []  # not Linux
    for line in mounts:
        fields, _, source = line.partition(" - ")
        if source.split(" ", 1)[0] in NOT_DISK_FILESYSTEMS:
            continue
        point = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), fields.split(" ")[4])
        if any(point == path or point.startswith(f"{path}/") for path in skipped):
            continue
        above = [root for root in searched if root == "/" or f"{point}/".startswith(f"{root}/")]
        try:
            device = os.stat(point).st_dev
            if all(os.stat(root).st_dev != device for root in above):
                left_out.add(point)
        except OSError:
            left_out.add(point)
    return sorted(left_out)


def _open_regular(path: Path, *, follow: bool = False) -> int:
    """A read-only descriptor of a regular file, never blocking.

    The path may have been swapped since it was listed: O_NONBLOCK keeps a FIFO or device from
    blocking the open, O_NOFOLLOW refuses a symlink, and nothing but a regular file is read.
    """
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOCTTY | (0 if follow else os.O_NOFOLLOW)
    fd = os.open(path, flags)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise OSError(errno.ELOOP, "not a regular file", str(path))
    return fd


def _search_binary(
    binary: Path, deadline: float | None
) -> tuple[tuple[int, int, int] | None, str | None]:
    """The version in the binary's release URL, or why the file was not read to the end."""
    fd = _open_regular(binary)
    try:
        tail = b""
        left = MAX_BINARY_BYTES
        while True:
            if deadline is not None and time.monotonic() >= deadline:
                return None, "time_budget"
            chunk = os.read(fd, min(_CHUNK, left))
            if not chunk:
                truncated = left == 0 and os.fstat(fd).st_size > MAX_BINARY_BYTES
                return None, "truncated" if truncated else None
            left -= len(chunk)
            if m := _RELEASE_URL.search(tail + chunk):
                if version := parse_version(m.group(1).decode()):
                    return version, None
            tail = chunk[-64:]
    finally:
        os.close(fd)


def _header_version(header: Path) -> tuple[int, int, int] | None:
    try:
        fd = _open_regular(header, follow=True)
        try:
            text = os.read(fd, MAX_HEADER_BYTES).decode(errors="replace")
        finally:
            os.close(fd)
    except OSError:
        return None
    parts = dict(_HEADER_DEFINE.findall(text))
    if {"MAJOR", "MINOR", "PATCH"} <= parts.keys():
        return (int(parts["MAJOR"]), int(parts["MINOR"]), int(parts["PATCH"]))
    return None


def read_node_version(
    binary: Path, issues: list[str] | None = None, deadline: float | None = None
) -> tuple[int, int, int] | None:
    """The version of a node binary without running it.

    The release URL compiled into the binary is the evidence. The adjacent
    ``include/node/node_version.h`` is only a fallback for builds without that URL: headers
    can be installed separately or outlive a replaced binary, and trusting them first could
    report a newer version than the one that runs (hiding an EOL finding).

    When the file was not fully searched, the reason (``truncated``, ``time_budget``,
    ``not_regular`` or ``unreadable``) is appended to ``issues``. A file gone since it was
    listed is just unknown.
    """
    try:
        version, issue = _search_binary(binary, deadline)
    except FileNotFoundError:
        return None
    except OSError as exc:
        version, issue = None, "not_regular" if exc.errno == errno.ELOOP else "unreadable"
    if issue and issues is not None:
        issues.append(issue)
    if version or issue not in (None, "truncated"):
        return version
    return _header_version(binary.parent.parent / "include" / "node" / "node_version.h")


def owner_of(path: Path) -> str:
    text = str(path)
    if "/actions-runner/" in text:
        return "runner"
    if "/.nvm/" in text:
        return "nvm"
    if "/linuxbrew/" in text:
        return "brew"
    if re.search(r"/\.(cursor|vscode|antigravity)-server/", text):
        return "ide"
    if text in {"/usr/bin/node", "/usr/bin/nodejs"} or text.startswith("/usr/lib/"):
        return "apt"
    if text.startswith("/home/"):
        return "user"
    return "unknown"


# --- judgement -----------------------------------------------------------------------------


def judge(
    path: Path,
    version: tuple[int, int, int],
    data: ReleaseData,
    today: date,
) -> Finding | None:
    major = version[0]
    line = data.line(major)
    current = _fmt(version)
    location = str(path).lstrip("/")
    meta: dict[str, object] = {
        "owner": owner_of(path),
        "runtime": "node",
        "major": major,
        "eol": line.eol.isoformat() if line.eol else None,
        "latest": _fmt(line.latest) if line.latest else None,
        "latest_security": _fmt(line.latest_security) if line.latest_security else None,
    }
    if line.eol is not None and line.eol <= today:
        return Finding(
            id="RUNTIME-NODE-EOL",
            scanner="runtime-eol",
            severity=Severity.CRITICAL,
            title=f"Node.js {current} is end-of-life (v{major} EOL {line.eol.isoformat()})",
            description=(
                f"Node.js {major}.x stopped receiving security fixes on {line.eol.isoformat()}. "
                f"Binary: /{location}."
            ),
            affected="node",
            current_version=current,
            fixed_version=None,
            remediation=(
                "Move to a supported major line (the owner's runtime update: runner self-update, "
                "nvm install, brew upgrade, apt upgrade) and remove this binary."
            ),
            location=location,
            metadata=meta,
        )
    if line.latest_security is not None and version < line.latest_security:
        fixed = _fmt(line.latest) if line.latest else _fmt(line.latest_security)
        return Finding(
            id="RUNTIME-NODE-OUTDATED",
            scanner="runtime-eol",
            severity=Severity.HIGH,
            title=f"Node.js {current} is older than the {major}.x security release",
            description=(
                f"Node.js {_fmt(line.latest_security)} is the newest security release of "
                f"{major}.x; this binary is {current}. Binary: /{location}."
            ),
            affected="node",
            current_version=current,
            fixed_version=fixed,
            remediation=f"Update this Node.js to {fixed} or later through its owner's tool.",
            location=location,
            metadata=meta,
        )
    return None


class RuntimeEolScanner:
    name = "runtime-eol"

    def __init__(self) -> None:
        self.evidence: dict[str, object] | None = None

    @staticmethod
    def is_available() -> bool:
        import shutil

        return shutil.which("find") is not None

    async def scan(self, config: ScanConfig, *, today: date | None = None) -> list[Finding]:
        today = today or datetime.now(UTC).date()
        cache_dir = Path(
            config.runtime_eol_cache_dir or Path.home() / ".cache" / "hardshell" / "runtime-eol"
        )
        data, sources = await load_release_data(cache_dir)
        timed_out: list[str] = []
        dropped: list[str] = []
        not_searched: list[str] = []
        binaries = await asyncio.to_thread(
            find_node_binaries,
            config.runtime_eol_roots,
            config.runtime_eol_timeout_seconds,
            timed_out,
            dropped,
            not_searched,
        )
        not_searched += host_parts_left_out(config.runtime_eol_roots)
        unknown: list[str] = []
        evidence: dict[str, object] = {
            "release_data": sources,
            "binaries": len(binaries),
            "unknown_version": unknown,
        }
        self.evidence = evidence
        if not_searched:
            # The search ran as configured, so this is no failure, but it is not the whole host.
            evidence["not_searched"] = sorted(set(not_searched))
            evidence["coverage"] = "partial"
        if timed_out:
            evidence["incomplete_roots"] = timed_out
            evidence["timeout_seconds"] = config.runtime_eol_timeout_seconds
        if dropped:
            evidence["dropped_binaries"] = len(dropped)
            evidence["dropped_sample"] = dropped[:EVIDENCE_SAMPLE]
        findings: list[Finding] = []
        not_read: dict[str, list[str]] = {}
        if not data.has_index and not data.has_eol:
            # Fail open: without release data nothing can be judged, and the scan goes on.
            evidence["skipped"] = "release_data_unavailable"
            evidence["coverage"] = "partial"
        else:
            deadline = time.monotonic() + READ_BUDGET_SECONDS
            for path in binaries:
                issues: list[str] = []
                version = await asyncio.to_thread(read_node_version, path, issues, deadline)
                for issue in issues:
                    not_read.setdefault(issue, []).append(str(path))
                if version is None:
                    if not issues:
                        unknown.append(str(path))
                    continue
                if finding := judge(path, version, data, today):
                    findings.append(finding)
            evidence["findings"] = len(findings)
            if unknown or not (data.has_index and data.has_eol):
                evidence["coverage"] = "partial"
        if not_read:
            evidence["not_fully_read"] = not_read
        if timed_out or dropped or not_read:
            # Partial coverage is not coverage: the scanner is recorded as failed. The findings
            # stay, so that one planted file cannot hide every other binary's.
            evidence["failure"] = "inventory_incomplete"
            raise ScanIncompleteError("inventory_incomplete", findings)
        evidence.setdefault("coverage", "complete")
        return findings
