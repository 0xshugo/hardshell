"""Trivy vulnerability scanner wrapper."""

from __future__ import annotations

import asyncio
import json
import os
import re
import shutil

from hardshell.config import ScanConfig
from hardshell.models import SEVERITY_UNKNOWN, Finding, Severity
from hardshell.scanners.os_support import support_gap

SEVERITY_MAP = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
}


STDERR_TAIL_BYTES = 2048

# Host rootfs scans skip container storage (image layers are scanned separately and
# exhaust the walk timeout) and volatile/pseudo filesystems (runc temp files vanish
# mid-walk and abort the scan).
ROOTFS_SKIP_DIRS = (
    "/var/lib/docker",
    "/var/lib/containerd",
    "/proc",
    "/sys",
    "/dev",
    "/run",
    "/tmp",
    "/var/tmp",
    "**/.orca/agent-runtimes",
)

# Volatile files that are created and deleted while an app runs and never carry packages.
# A file that vanishes between readdir and lstat aborts the whole rootfs walk (2026-12-07:
# ~/.codex/goals_1.sqlite-shm), so these are skipped by name. Only SQLite side files and
# runtime lock artifacts are listed. Do not add ``*.lock``: poetry.lock, yarn.lock,
# Cargo.lock, Gemfile.lock and composer.lock are package manifests trivy must still read.
ROOTFS_SKIP_FILES = (
    "**/*-shm",
    "**/*-wal",
    "**/*-journal",
    "**/LOCK",
    "**/.lock",
    "**/*.lck",
)

# Trivy reads these files from the current directory and every flag from ``TRIVY_*``. They can drop
# findings (ignore list, severity, only fixed ones, another database) without a word in the report.
SETTINGS_FILES = ("trivy.yaml", ".trivyignore", ".trivyignore.yaml", ".trivyignore.yml")
HARMLESS_ENV = frozenset(
    "TRIVY_" + name
    for name in (
        "CACERT",
        "CACHE_DIR",
        "DEBUG",
        "DISABLE_TELEMETRY",
        "FORMAT",  # always given on the command line, which wins
        "NO_PROGRESS",
        "QUIET",
        "SCANNERS",  # always given on the command line, which wins
        "SKIP_VERSION_CHECK",
        "TIMEOUT",
    )
)

# trivy's walk error when a file disappears mid-scan, e.g.
# "walk dir error: unknown error with /x/y-shm: file info error: lstat /x/y-shm: no such file".
_VANISHED_FILE = re.compile(
    r"(?:walk dir error|file info error|lstat\b)[^\n]*no such file or directory",
    re.IGNORECASE,
)

_SECRET_KEY = (
    r"[\w.-]*(?:token|secret|passw(?:or)?d|api[_-]?key"
    r"|auth\w*|credential\w*|private[_-]?key)[\w.-]*"
)
_KNOWN_TOKENS = (
    r"gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}"
    r"|xox[abprs]-[A-Za-z0-9-]{10,}|sk-[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}"
)
_SECRET_KEY_PATTERN = re.compile(_SECRET_KEY, re.IGNORECASE)
_QUOTED_STRING = r'"(?:\\.|[^"\\])*"' + r"|'(?:\\.|[^'\\])*'"
_ASSIGNMENT = re.compile(
    r"(?P<key>" + _QUOTED_STRING + r"|\b" + _SECRET_KEY + r")(?P<separator>\s*[=:]\s*)",
    re.IGNORECASE,
)
_SINGLE_QUOTED_VALUE = re.compile(r"'(?:\\.|[^'\\])*'")
_JSON_DECODER = json.JSONDecoder()
# Order matters: bearer/basic values first so "Authorization: Bearer x" loses x.
_REDACTIONS = [
    (re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]+"), r"\1 <REDACTED>"),
    (re.compile(r"(?i)(\b[a-z][a-z0-9+.-]*://)[^/\s:@]+(?::[^/\s@]*)?@"), r"\1<REDACTED>@"),
    (re.compile(r"\b(?:" + _KNOWN_TOKENS + r")\b"), "<REDACTED>"),
    (re.compile(r"\b[A-Za-z0-9+_=-]{32,}\b"), "<REDACTED>"),
]


def _redact_secret_fields(text: str) -> str:
    """Remove complete secret values, including escaped JSON strings and containers."""
    chunks: list[str] = []
    cursor = 0
    for match in _ASSIGNMENT.finditer(text):
        if match.start() < cursor:
            continue
        key = match["key"]
        if key.startswith('"'):
            try:
                key = json.loads(key)
            except json.JSONDecodeError:
                continue
        elif key.startswith("'"):
            key = key[1:-1]
        if not _SECRET_KEY_PATTERN.fullmatch(key):
            continue

        start = match.end()
        if start == len(text):
            continue
        replacement = "<REDACTED>"
        if text[start] in '"[{':
            try:
                _, end = _JSON_DECODER.raw_decode(text, start)
                replacement = '"<REDACTED>"'
            except (ValueError, RecursionError):
                # A malformed/truncated value has no trustworthy end. Fail closed
                # rather than emit a suffix that may still contain the secret.
                end = len(text)
        elif text[start] == "'":
            quoted = _SINGLE_QUOTED_VALUE.match(text, start)
            end = quoted.end() if quoted else len(text)
            replacement = "'<REDACTED>'"
        else:
            value = re.match(r"\S+", text[start:])
            end = start + len(value[0]) if value else start
        chunks.append(text[cursor:start])
        chunks.append(replacement)
        cursor = end
    chunks.append(text[cursor:])
    return "".join(chunks)


def redact(text: str) -> str:
    for pattern, repl in _REDACTIONS[:2]:
        text = pattern.sub(repl, text)
    text = _redact_secret_fields(text)
    for pattern, repl in _REDACTIONS[2:]:
        text = pattern.sub(repl, text)
    return text


def stderr_tail(raw: bytes, limit: int = STDERR_TAIL_BYTES) -> str:
    """Return the redacted tail of stderr, at most ``limit`` bytes of UTF-8."""
    text = redact(raw.decode(errors="replace"))
    encoded = text.encode()
    if len(encoded) <= limit:
        return text
    return encoded[-limit:].decode(errors="ignore")


def cache_args(cache_dir: str | None) -> list[str]:
    """``--cache-dir`` args shared by every trivy invocation (rootfs and image)."""
    return ["--cache-dir", cache_dir] if cache_dir else []


def failure_evidence(
    failure: str,
    returncode: int | None,
    stdout: bytes,
    stderr: bytes,
    tail_limit: int = STDERR_TAIL_BYTES,
) -> dict[str, object]:
    return {
        "failure": failure,
        "returncode": returncode,
        "stdout_bytes": len(stdout or b""),
        "stderr_tail": stderr_tail(stderr or b"", tail_limit),
    }


def load_report(raw: str) -> dict:
    """Validate a trivy JSON report and return it; ``Results`` is a non-empty list."""
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        raise RuntimeError("scanner_invalid_report") from None
    if (
        not isinstance(data, dict)
        or not isinstance(data.get("Results"), list)
        or not data["Results"]
    ):
        raise RuntimeError("scanner_invalid_report")
    for result in data["Results"]:
        if not isinstance(result, dict):
            raise RuntimeError("scanner_invalid_report")
    return data


def parse_report(raw: str) -> list[dict]:
    """Validate a trivy JSON report and return its ``Results`` list."""
    return load_report(raw)["Results"]


def _name(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def settings_gap() -> str | None:
    """Whether trivy would pick up settings that can hide results. Call it before the run."""
    if any(os.path.lexists(name) for name in SETTINGS_FILES) or any(
        name.startswith("TRIVY_") and name not in HARMLESS_ENV for name in os.environ
    ):
        return "scanner_settings_may_hide_results"
    return None


def _entries(result: dict, key: str, *names: str) -> int | None:
    """How many entries the list has; ``None`` when it is not a list of named entries."""
    entries = result.get(key)
    if entries is None:
        return 0
    if not isinstance(entries, list) or not all(
        isinstance(entry, dict) and all(_name(entry.get(name)) for name in names)
        for entry in entries
    ):
        return None
    return len(entries)


def os_packages_gap(report: dict) -> str | None:
    """Why the report does not prove that the OS packages were checked; ``None`` when it does.

    Trivy exits 0 also when it did not recognise the OS, has no advisories for it (Fedora: the OS
    is named, but no result has the class ``os-pkgs``; Debian testing and Kali: all packages are
    listed, none can match) or none that are current (end of support). The proof is an OS release
    known to be checked plus an ``os-pkgs`` result that names at least one package.
    """
    metadata = report.get("Metadata")
    os_info = metadata.get("OS") if isinstance(metadata, dict) else None
    if (
        not isinstance(os_info, dict)
        or not _name(os_info.get("Family"))
        or not _name(os_info.get("Name"))
    ):
        return "os_not_detected"
    if os_info.get("EOSL", False) is not False:
        return "os_out_of_support"
    if gap := support_gap(os_info["Family"], os_info["Name"]):
        return gap
    counts: list[int | None] = []
    for result in report["Results"]:
        if result.get("Class") == "os-pkgs":
            counts.append(_entries(result, "Packages", "Name"))
            counts.append(_entries(result, "Vulnerabilities", "VulnerabilityID", "PkgName"))
    return None if None not in counts and any(counts) else "os_packages_not_checked"


def host_coverage(report: dict, target: str, settings: str | None = None) -> dict[str, object]:
    """Whether the report covers the whole host, for ``scanner_evidence``."""
    gap = "target_is_not_the_host" if target != "/" else os_packages_gap(report) or settings
    return {"coverage": "partial", "coverage_gap": gap} if gap else {"coverage": "complete"}


def vuln_location(target: str, vuln: dict) -> str | None:
    """Most specific path trivy gives: per-package PkgPath, else the result Target."""
    return vuln.get("PkgPath") or target or None


def result_findings(
    results: list[dict],
    scanner: str,
    *,
    affected_suffix: str = "",
    metadata: dict[str, object] | None = None,
) -> list[Finding]:
    findings: list[Finding] = []
    for result in results:
        target = result.get("Target", "") or ""
        vulnerabilities = result.get("Vulnerabilities") or []
        if not isinstance(vulnerabilities, list) or not all(
            isinstance(vuln, dict) for vuln in vulnerabilities
        ):
            raise RuntimeError("scanner_invalid_report")
        for vuln in vulnerabilities:
            cve_id = vuln.get("VulnerabilityID", "UNKNOWN")
            sev = SEVERITY_MAP.get(str(vuln.get("Severity", "UNKNOWN")))
            meta: dict[str, object] = dict(metadata or {})
            if sev is None:
                sev = Severity.INFO
                meta[SEVERITY_UNKNOWN] = True
            meta["target"] = target
            if result.get("Type"):
                meta["target_type"] = result["Type"]
            layer = vuln.get("Layer") or {}
            if isinstance(layer, dict) and layer.get("DiffID"):
                meta["layer_diff_id"] = layer["DiffID"]
            findings.append(
                Finding(
                    id=cve_id,
                    scanner=scanner,
                    severity=sev,
                    title=vuln.get("Title", cve_id),
                    description=(vuln.get("Description") or "")[:500],
                    affected=f"{vuln.get('PkgName', target)}{affected_suffix}",
                    current_version=vuln.get("InstalledVersion"),
                    fixed_version=vuln.get("FixedVersion"),
                    location=vuln_location(target, vuln),
                    metadata=meta,
                )
            )
    return findings


class TrivyScanner:
    name = "trivy"

    @staticmethod
    def is_available() -> bool:
        return shutil.which("trivy") is not None

    def _build_cmd(self, target: str, cache_dir: str | None = None) -> list[str]:
        subcommand = "rootfs"
        if target.startswith("/") and target != "/":
            subcommand = "fs"

        cmd = [
            "trivy",
            subcommand,
            "--format",
            "json",
            "--quiet",
            "--scanners",
            "vuln",
            "--timeout",
            "10m",
            *cache_args(cache_dir),
        ]
        if subcommand == "rootfs":
            for path in ROOTFS_SKIP_DIRS:
                cmd += ["--skip-dirs", path]
            for pattern in ROOTFS_SKIP_FILES:
                cmd += ["--skip-files", pattern]
        return cmd + [target]

    @staticmethod
    async def _run(cmd: list[str]) -> tuple[int | None, bytes, bytes]:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await proc.communicate()
        return proc.returncode, stdout, stderr

    async def scan(self, config: ScanConfig) -> list[Finding]:
        self.evidence = None
        cmd = self._build_cmd(config.trivy_target, config.trivy_cache_dir)
        settings = settings_gap()

        returncode, stdout, stderr = await self._run(cmd)
        retry: dict[str, object] = {}
        if returncode != 0 and _VANISHED_FILE.search((stderr or b"").decode(errors="replace")):
            # A file vanished mid-walk. Rerun once; a second failure stays failed.
            retry = {"retried": True, "first_error": stderr_tail(stderr or b"")}
            returncode, stdout, stderr = await self._run(cmd)

        if returncode != 0:
            self.evidence = {
                **failure_evidence("scanner_nonzero", returncode, stdout, stderr),
                **retry,
            }
            raise RuntimeError("scanner_nonzero")

        try:
            report = load_report(stdout.decode(errors="replace"))
            findings = result_findings(report["Results"], self.name)
        except RuntimeError as exc:
            self.evidence = {**failure_evidence(str(exc), returncode, stdout, stderr), **retry}
            raise
        self.evidence = {**host_coverage(report, config.trivy_target, settings), **retry}
        return findings

    def _parse(self, raw: str) -> list[Finding]:
        return result_findings(parse_report(raw), self.name)
