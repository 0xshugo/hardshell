"""Guardian (paid) client: register a machine, send a posture summary, show the trust page.

What leaves the machine is never the scan report. ``build_payload`` builds new data from
counts, fixed-vocabulary words, normalised times and digests; a word this file does not know
is sent as ``other``, and a 0 nobody verified is sent as ``null``. The full list of what is
sent is in docs/guardian.md.

The destination is a constant on purpose: there is no option, setting or environment variable
that changes it.
"""

from __future__ import annotations

import copy
import fcntl
import getpass
import hashlib
import json
import os
import re
import secrets
import stat
import sys
import threading
import time
from collections import Counter
from contextlib import contextmanager, nullcontext, suppress
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

import httpx

from hardshell.models import (
    ALLOWLISTED_COUNTS,
    HOST_VULNERABILITY_SCANNERS,
    SEVERITY_UNKNOWN,
    scanner_outcomes,
)

OFFICIAL_HOST = "hardshell.aoifuture.com"
OFFICIAL_ORIGIN = f"https://{OFFICIAL_HOST}"
ACTIVATE_PATH = "/v1/licenses/activate"
REFRESH_PATH = "/v1/licenses/refresh"
HEARTBEAT_PATH = "/v1/witness/heartbeat"
UNPUBLISH_PATH = "/v1/witness/unpublish"
PUBLISH_PATH = "/v1/witness/publish"
DEACTIVATE_PATH = "/v1/licenses/deactivate"
STATE_DIR = Path("/etc/hardshell/guardian")
SERVICE_USER = "hardshell-guardian"

INTERVAL_SECONDS = 1800
STALE_AFTER_SECONDS = INTERVAL_SECONDS * 2 + 60
TIMEOUT_SECONDS = 10.0
LOCK_WAIT_SECONDS = 30.0  # longer than the two requests of one send
MAX_RESPONSE_BYTES = 64 * 1024
# An ordinary Ubuntu server with kernel headers has more than 30,000 findings (about 40 MB).
MAX_REPORT_BYTES = 128 * 1024 * 1024
MAX_REPORT_AGE_SECONDS = 24 * 3600
MAX_CLOCK_SKEW_SECONDS = 300
TOKEN_MARGIN_SECONDS = 60
PAGE_CACHE_SECONDS = 31.0  # a published page may be served from a cache for 30 seconds
MAX_RECEIPT_DIGESTS = 25

EXIT_RETRY = 1  # temporary: the next timer run tries again
EXIT_ACTION = 2  # somebody has to do something (licence, name, setup)
EXIT_REPORT = 3  # the scan results are missing, broken or too old: nothing was sent

OTHER = "other"
SEVERITIES = ("critical", "high", "medium", "low", "info")
SCANNERS = frozenset(
    {
        "system",
        "ssl",
        "agent-registry",
        "tool-mcp",
        "secret-config",
        "trivy",
        "trivy-image",
        "runtime-eol",
        "grype",
        "lynis",
        "nuclei",
    }
)
PRODUCTS = frozenset({"nginx", "php"})
CASE_STATUSES = frozenset({"actionable", "potentially_affected", "needs_evidence", "not_affected"})
GAP_REASONS = frozenset(
    {
        "acquisition_failed",
        "coolify_recreate_image_unverified",
        "coolify_recreate_reverts_nginx",
        "early_warning_config_invalid",
        "embedded_nginx_unverified",
        "image_changed",
        "inventory_failed",
        "kev_stale_or_missing",
        "nginx_advisories_unavailable",
        "nginx_runtime_unverified",
        "nginx_severity_unparsed",
        "origin_blocked_or_cooling_down",
        "origin_request_budget_exhausted",
        "php_runtime_unverified",
        "preannouncement_feed_unavailable",
        "runtime_collection_budget_exceeded",
        "runtime_probe_timeout",
        "source_cooling_down",
        "source_request_failed",
        "stale_or_missing_observation",
        "vendor_details_unavailable",
    }
)

_NODE_ID = re.compile(r"[A-Za-z0-9_.:-]{4,128}")
_SLUG = re.compile(r"[a-z0-9][a-z0-9-]{2,62}")
_LICENSE_KEY = re.compile(r"HS-[A-Z0-9]{2,8}(?:-[A-Z0-9]{4}){4}")
_TOKEN = re.compile(r"[\x21-\x7e]{16,8192}")
# The stored files and what an interrupted write leaves behind.
# ``key`` and ``token`` are the two files that versions before the first release wrote.
_OWN_NAMES = r"(?:registration\.json|state\.json|key|token)"
_OWN_FILE = re.compile(rf"{_OWN_NAMES}|\.{_OWN_NAMES}\.[0-9a-f]{{16}}")
_NOT_SHOWN = "(not shown)"

# Fixed texts only: nothing the server answers is ever printed.
_REFUSALS = {
    "invalid_license_key": "the licence key was not accepted; check the key you received",
    "license_revoked": "the licence was cancelled; renew it, then run activate again",
    "license_expired": "the licence was cancelled or has expired; renew it, then run "
    "activate again",
    "license_inactive": "the licence is not active; check the payment, then run activate again",
    "node_limit_exceeded": "the licence already has its maximum number of machines; use the name "
    "of a registered machine or a larger plan",
    "node_not_activated": "this machine is not registered; run activate again",
    "invalid_node_id": "the machine name was not accepted; choose another --node-id",
    "slug_already_claimed": "that public name is already taken; choose another --slug",
    "invalid_public_slug": "the public name was not accepted; choose another --slug",
    "entitlement_required": "the registration was not accepted; run activate again",
    "oob_witness_not_entitled": "this licence does not include regular sending; check your plan",
    "trust_page_not_entitled": "this licence does not include the trust page; check your plan",
    "not_found": "the server does not offer this operation yet",
}

# Always None in the product. Tests put an in-process httpx transport here.
_transport: httpx.BaseTransport | None = None


class GuardianError(Exception):
    """A failure whose message is safe to print: fixed text, never input or server data."""

    def __init__(self, message: str, exit_code: int, *, refused: bool = False) -> None:
        super().__init__(message)
        self.exit_code = exit_code
        self.refused = refused  # a clear no of the server: it changed nothing


class NotRegisteredError(GuardianError):
    """There is no registration here, or its file is damaged."""

    def __init__(self) -> None:
        super().__init__(
            "this machine is not registered; run hardshell guardian activate", EXIT_ACTION
        )


class UnsafeModeError(GuardianError):
    """The file is there, but its owner or mode is wrong. What it says is unknown, not damaged."""


def _now() -> int:
    return int(time.time())


def _format_time(epoch: int) -> str:
    return datetime.fromtimestamp(epoch, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _count(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


# ── What is sent ─────────────────────────────────────────────────────────────


def _known(value: object, vocabulary: frozenset[str]) -> str:
    return value if isinstance(value, str) and value in vocabulary else OTHER


def _drop_finding_text(item: dict) -> dict:
    """Keep only what the summary counts, so that a large report needs little memory."""
    if not {"id", "scanner", "severity"} <= item.keys():
        return item
    return {key: item[key] for key in ("severity", "in_cisa_kev", "metadata") if key in item}


def _read_report(path: Path, option: str) -> dict:
    """Read one report. Only a regular file of a sane size; messages never name the path."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
        with os.fdopen(fd, "rb") as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                raise ValueError
            raw = handle.read(MAX_REPORT_BYTES + 1)
        if len(raw) > MAX_REPORT_BYTES:
            raise GuardianError(f"the {option} file is too large; nothing was sent", EXIT_REPORT)
        data = json.loads(raw, object_hook=_drop_finding_text)
        if not isinstance(data, dict):
            raise ValueError
    except (OSError, ValueError, RecursionError):
        raise GuardianError(
            f"the {option} file is missing or unreadable; nothing was sent", EXIT_REPORT
        ) from None
    return data


def _broken(option: str) -> GuardianError:
    return GuardianError(
        f"the {option} file is not a complete report; nothing was sent", EXIT_REPORT
    )


def _report_time(value: object, option: str, now: int) -> str:
    try:
        if not isinstance(value, str):
            raise ValueError
        parsed = datetime.fromisoformat(value)
        if parsed.tzinfo is None:
            raise ValueError
        epoch = int(parsed.timestamp())
    except (ValueError, OverflowError):
        raise _broken(option) from None
    if epoch < now - MAX_REPORT_AGE_SECONDS:
        raise GuardianError(
            f"the {option} file is more than 24 hours old; run the check again. Nothing was sent",
            EXIT_REPORT,
        )
    if epoch > now + MAX_CLOCK_SKEW_SECONDS:
        raise GuardianError(
            f"the {option} file is dated in the future; check the clock. Nothing was sent",
            EXIT_REPORT,
        )
    return _format_time(epoch)


def _dicts(value: object, option: str) -> list[dict]:
    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        raise _broken(option)
    return value


def _verified(count: int, sure: bool) -> int | None:
    """A 0 is sent only when it was verified; otherwise it is ``null`` (not verified)."""
    return count if count or sure else None


def _scan_section(data: dict, now: int) -> tuple[dict, bool]:
    option = "--scan"
    counts = dict.fromkeys(SEVERITIES, 0)
    kev_open = 0
    for finding in _dicts(data.get("findings"), option):
        severity = _known(finding.get("severity"), frozenset(SEVERITIES))
        metadata = finding.get("metadata")
        if isinstance(metadata, dict) and SEVERITY_UNKNOWN in metadata:
            severity = OTHER
        counts[severity] = counts.get(severity, 0) + 1
        kev_open += finding.get("in_cisa_kev") is True
    # Findings that the allowlist took out are only counted in the report. They are open all the
    # same, so they are added here, and a check that left some out is a part of the check.
    removed = data.get("allowlisted")
    whole = (
        isinstance(removed, dict)
        and removed.keys() == set(ALLOWLISTED_COUNTS)
        and all(_count(value) for value in removed.values())
        and not any(removed.values())
    )
    for name, count in removed.items() if isinstance(removed, dict) else ():
        if not (_count(count) and count):
            continue
        if name == "in_cisa_kev":
            kev_open += count
        else:
            severity = _known(name, frozenset(SEVERITIES))
            counts[severity] = counts.get(severity, 0) + count
    scanners = data.get("scanner_status")
    if not isinstance(scanners, dict):
        raise _broken(option)
    done, missed = scanner_outcomes(scanners, data.get("scanner_evidence"))
    failed = sorted({_known(name, SCANNERS) for name in missed})
    completed = sorted({_known(name, SCANNERS) for name in done} - set(failed))
    if not (completed or failed) or data.get("status") not in ("complete", "partial"):
        status = "unverified"
    elif failed or data["status"] == "partial" or not whole:
        status = "partial"
    else:
        status = "complete"
    # Without a check of the host's packages, no findings only means that nobody looked.
    looked = not HOST_VULNERABILITY_SCANNERS.isdisjoint(completed)
    clean = status == "complete" and looked and OTHER not in counts
    kev_checked = data.get("kev_checked") is True and looked
    section = {
        "scanned_at": _report_time(data.get("timestamp"), option, now),
        "status": status,
        "counts": {name: _verified(count, clean) for name, count in counts.items()},
        "kev_checked": kev_checked,
        "kev_open": _verified(kev_open, clean and kev_checked),
        "completed_scanners": completed,
        "failed_scanners": failed,
    }
    return section, clean and kev_checked


def _early_warning_section(data: dict, now: int) -> tuple[dict, bool]:
    option = "--early-warning"
    _report_time(data.get("generated_at"), option, now)
    cases = Counter(
        _known(case.get("status"), CASE_STATUSES) for case in _dicts(data.get("cases"), option)
    )
    # A failed inventory leaves these two lists out and says so in feed_gaps.
    gaps = _dicts(data.get("feed_gaps"), option) + _dicts(data.get("coverage_gaps", []), option)
    runtimes = _dicts(data.get("observed_runtimes", []), option)
    reasons = Counter(_known(gap.get("reason"), GAP_REASONS) for gap in gaps)
    clean = not gaps and set(cases) <= {"not_affected"}
    section = {
        "actionable": _verified(cases["actionable"], clean),
        "coverage_gaps_total": len(gaps),
        "coverage_gaps_by_reason": dict(sorted(reasons.items())),
        "observed_products": sorted({_known(item.get("product"), PRODUCTS) for item in runtimes}),
    }
    return section, clean


def _receipts_section(directory: Path) -> dict | None:
    """Count and digest the remediation receipts; their content is not sent."""
    digests = []
    try:
        for path in sorted(directory.iterdir()):
            if path.suffix != ".json" or not path.is_file():
                continue
            raw = path.read_bytes()
            try:
                if not isinstance(json.loads(raw), dict):
                    continue
            except (ValueError, RecursionError):
                continue
            digests.append({"receipt_sha256": hashlib.sha256(raw).hexdigest()})
    except OSError:
        return None
    return {"count": len(digests), "digests": digests[-MAX_RECEIPT_DIGESTS:]}


def build_payload(scan: dict, early_warning: dict, receipts_dir: Path, now: int) -> dict:
    """Build the posture summary from scratch; no string of the inputs is copied."""
    scan_section, scan_clean = _scan_section(scan, now)
    warning_section, warning_clean = _early_warning_section(early_warning, now)
    if (
        scan_section["counts"]["critical"]
        or scan_section["kev_open"]
        or warning_section["actionable"]
    ):
        overall = "attention_required"
    elif scan_clean and warning_clean:
        overall = "verified"
    else:
        overall = "partial_verified"
    payload = {
        "schema_version": 1,
        "purpose": "hardshell.posture_summary.v1",
        "overall_status": overall,
        "scan": scan_section,
        "early_warning": warning_section,
    }
    receipts = _receipts_section(receipts_dir)
    if receipts is not None:
        payload["remediation_receipts"] = receipts
    return payload


def _envelope(payload: dict) -> dict:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return {
        "payload": payload,
        "content_sha256": hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
    }


# ── What is stored ───────────────────────────────────────────────────────────


@dataclass(frozen=True)
class Registration:
    key: str
    token: str
    node_id: str
    refresh_after: int
    expires_at: int


MAX_NAMES = 8


@dataclass
class State:
    node_id: str
    slug: str | None = None
    last_success: int | None = None
    unpublished: bool = False  # the owner took the page down; send leaves the name out
    # None: the fields above are what the server last answered. A list, also an empty one: it is
    # NOT KNOWN whether the page is public, and these are the names it may have. It is saved
    # before a request that may publish, so it also stays when the command is killed.
    maybe_public: list[str] | None = None

    @property
    def hidden(self) -> bool:
        """The server's last answer was that there is no public page."""
        return self.maybe_public is None and (self.unpublished or self.slug is None)

    def names(self) -> list[str]:
        """The names under which the page is, may be or was public, the current one first."""
        names = [self.slug] if self.slug else []
        return list(dict.fromkeys([*names, *(self.maybe_public or [])]))[:MAX_NAMES]

    def doubtful(self, slug: str | None = None) -> State:
        """The same machine, but the page may be public now, also under ``slug``."""
        names = [slug] if slug else []
        names = list(dict.fromkeys([*names, *self.names()]))[:MAX_NAMES]
        return State(self.node_id, self.slug, self.last_success, False, names)

    def settle(self, slug: str | None, unpublished: bool = False) -> None:
        """What the server answered."""
        self.slug, self.unpublished, self.maybe_public = slug, unpublished, None


class Store:
    """Files in the state directory, always opened relative to its checked descriptor."""

    def __init__(self, dir_fd: int) -> None:
        self._dir = dir_fd

    def _read(self, name: str) -> str | None:
        try:
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=self._dir)
        except FileNotFoundError:
            return None
        except OSError:
            raise self._unsafe_file(name) from None
        try:
            if not _is_private_file(os.fstat(fd)):  # also a directory, which fdopen refuses
                raise self._unsafe_file(name)
            with os.fdopen(fd, "rb", closefd=False) as handle:
                raw = handle.read(MAX_RESPONSE_BYTES)
        finally:
            os.close(fd)
        try:
            return raw.decode("ascii")
        except UnicodeDecodeError:
            return ""

    def _unsafe_file(self, name: str) -> GuardianError:
        path = STATE_DIR / name
        text = f"{path} must be a regular file that only its owner can read (mode 0600, no link)"
        with suppress(OSError):
            info = os.stat(name, dir_fd=self._dir, follow_symlinks=False)
            if stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
                repair = f"sudo chmod 600 {path}"
                if info.st_uid != os.geteuid():
                    repair = f"sudo chown {SERVICE_USER}:{SERVICE_USER} {path} && {repair}"
                return UnsafeModeError(f"{text}; correct it with: {repair}", EXIT_ACTION)
        return GuardianError(text, EXIT_ACTION)

    def _write(self, name: str, text: str) -> None:
        temporary = f".{name}.{secrets.token_hex(8)}"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        try:
            fd = os.open(temporary, flags, 0o600, dir_fd=self._dir)
            try:
                with os.fdopen(fd, "w", encoding="ascii") as handle:
                    handle.write(text)
                    handle.flush()
                    os.fsync(handle.fileno())
                os.replace(temporary, name, src_dir_fd=self._dir, dst_dir_fd=self._dir)
            except BaseException:
                os.unlink(temporary, dir_fd=self._dir)
                raise
            os.fsync(self._dir)
        except OSError:
            raise GuardianError(
                f"cannot write to {STATE_DIR}; check free space and permissions", EXIT_RETRY
            ) from None

    def _read_json(self, name: str) -> dict:
        try:
            data = json.loads(self._read(name) or "{}")
        except (ValueError, RecursionError):
            return {}
        return data if isinstance(data, dict) else {}

    def save_registration(self, registration: Registration) -> None:
        """One file, replaced in one step: a key and a token of two registrations never mix."""
        self._write("registration.json", json.dumps(vars(registration)) + "\n")

    def registration(self) -> Registration:
        data = self._read_json("registration.json")
        key, token, node_id = data.get("key"), data.get("token"), data.get("node_id")
        if not (
            isinstance(key, str)
            and _LICENSE_KEY.fullmatch(key)
            and isinstance(token, str)
            and _TOKEN.fullmatch(token)
            and isinstance(node_id, str)
            and _NODE_ID.fullmatch(node_id)
            and _count(data.get("refresh_after"))
            and _count(data.get("expires_at"))
        ):
            raise NotRegisteredError
        return Registration(key, token, node_id, data["refresh_after"], data["expires_at"])

    def save_state(self, state: State) -> None:
        self._write("state.json", json.dumps(vars(state)) + "\n")

    def state(self, node_id: str) -> State:
        """What is known about the page. Without a usable record of this machine nothing is."""
        data = self._read_json("state.json")
        state = State(node_id, maybe_public=[])
        if data.get("node_id") != node_id:
            return state
        slug, last = data.get("slug"), data.get("last_success")
        if isinstance(slug, str) and _SLUG.fullmatch(slug):
            state.slug = slug
        if _count(last):
            state.last_success = last
        if state.slug != slug:
            return state
        maybe, unpublished = data.get("maybe_public", ...), data.get("unpublished", False)
        if isinstance(maybe, list):
            state.maybe_public = [
                name for name in maybe if isinstance(name, str) and _SLUG.fullmatch(name)
            ]
        elif maybe is None and isinstance(unpublished, bool):
            state.settle(state.slug, unpublished)
        elif maybe is ... and state.slug and unpublished is False:
            state.settle(state.slug)
        # Files of versions without "maybe_public" did not record a lost answer, so what they
        # say about a page that is not public waits for the next answer of the server.
        return state

    def record(self) -> State | None:
        """The last record about a page, of whichever machine name it is."""
        node_id = self._read_json("state.json").get("node_id")
        if not isinstance(node_id, str) or not _NODE_ID.fullmatch(node_id):
            return None
        return self.state(node_id)

    def may_hold_key(self) -> bool:
        """Whether there is a file, damaged or not, that may hold a licence key."""
        try:
            names = os.listdir(self._dir)
        except OSError:
            raise GuardianError(f"cannot read or write {STATE_DIR}", EXIT_ACTION) from None
        return any(_OWN_FILE.fullmatch(name) and "state.json" not in name for name in names)

    def purge(self) -> bool:
        """Delete everything this client writes, damaged or not. True if there was anything.

        Unlinking never follows a link, and other files in the directory are left alone.
        What is known about the page goes last, and stays while something else does.
        """
        found, stuck = False, None
        try:
            for name in sorted(os.listdir(self._dir), key=lambda name: name == "state.json"):
                if not _OWN_FILE.fullmatch(name) or (stuck and name == "state.json"):
                    continue
                found = True
                try:
                    os.unlink(name, dir_fd=self._dir)
                except OSError:
                    stuck = name
            os.fsync(self._dir)
        except OSError:
            raise GuardianError(f"cannot read or write {STATE_DIR}", EXIT_ACTION) from None
        if stuck is not None:
            raise GuardianError(
                f"{STATE_DIR / stuck} could not be deleted; delete it by hand", EXIT_ACTION
            )
        return found


def _is_private_file(info: os.stat_result) -> bool:
    return (
        stat.S_ISREG(info.st_mode)
        and info.st_uid == os.geteuid()
        and not info.st_mode & 0o077
        and info.st_nlink == 1
    )


def _lock(fd: int) -> None:
    """One command at a time per directory, so that a running send cannot write back what
    deactivate or another activate has just replaced. The lock ends with the process."""
    deadline = time.monotonic() + LOCK_WAIT_SECONDS
    while True:
        try:
            return fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            if time.monotonic() >= deadline:
                raise GuardianError(
                    "another guardian command is still running; nothing was changed, try again",
                    EXIT_RETRY,
                ) from None
        except OSError:
            raise GuardianError(f"cannot lock {STATE_DIR}", EXIT_ACTION) from None
        time.sleep(0.05)


@contextmanager
def open_store():
    """The checked state directory, locked for the whole read, request and write."""
    try:
        fd = os.open(STATE_DIR, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        raise GuardianError(
            f"{STATE_DIR} does not exist; create it with: sudo install -d -m 0700 "
            f"-o {SERVICE_USER} -g {SERVICE_USER} {STATE_DIR}",
            EXIT_ACTION,
        ) from None
    except PermissionError:
        raise _wrong_user() from None
    except OSError:
        raise GuardianError(
            f"{STATE_DIR} must be a real directory, not a link", EXIT_ACTION
        ) from None
    try:
        info = os.fstat(fd)
        if info.st_uid != os.geteuid():
            raise _wrong_user()
        if info.st_mode & 0o077:
            raise GuardianError(
                f"{STATE_DIR} is open to other users; set its mode to 0700", EXIT_ACTION
            )
        _lock(fd)
        yield Store(fd)
    finally:
        os.close(fd)


def _wrong_user() -> GuardianError:
    return GuardianError(
        f"{STATE_DIR} belongs to another user; run this as its owner "
        f"(for example: sudo -u {SERVICE_USER} hardshell guardian ...)",
        EXIT_ACTION,
    )


def read_license_key(source: str) -> str:
    """Read the key from a private file, or from standard input for ``-``."""
    try:
        if source == "-":
            if sys.stdin.isatty():
                text = getpass.getpass("Licence key (not shown): ")
            else:
                text = sys.stdin.read(4096)
        else:
            fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
            with os.fdopen(fd, "rb") as handle:
                if not _is_private_file(os.fstat(handle.fileno())):
                    raise GuardianError(
                        "the key file must be a regular file that only you can read; "
                        "run chmod 600 on it",
                        EXIT_ACTION,
                    )
                text = handle.read(4096).decode("ascii")
    except (OSError, ValueError, EOFError):
        # The value is not repeated: somebody may have typed the key itself here.
        raise GuardianError(
            "cannot read the key; --key-file takes a file name (not a link), or - for "
            "standard input",
            EXIT_ACTION,
        ) from None
    key = text.strip()
    if not _LICENSE_KEY.fullmatch(key):
        raise GuardianError("the key does not look like a licence key", EXIT_ACTION)
    return key


# ── Talking to the server ────────────────────────────────────────────────────


def _check_destination(url: httpx.URL) -> None:
    if (url.scheme, url.host, url.port, url.userinfo) != ("https", OFFICIAL_HOST, None, b""):
        raise GuardianError("refused to send to an unofficial destination", EXIT_ACTION)


def _exchange(method: str, path: str, body: dict | None) -> tuple[int, bytes]:
    raw = b""
    try:
        with httpx.Client(
            timeout=TIMEOUT_SECONDS,
            follow_redirects=False,
            trust_env=False,
            transport=_transport,
            headers={"User-Agent": "hardshell-guardian", "Accept-Encoding": "identity"},
        ) as client:
            request = client.build_request(method, OFFICIAL_ORIGIN + path, json=body)
            _check_destination(request.url)
            response = client.send(request, stream=True)
            try:
                for chunk in response.iter_raw():
                    raw += chunk
                    if len(raw) > MAX_RESPONSE_BYTES:
                        raise _bad_answer()
                return response.status_code, raw
            finally:
                response.close()
    except httpx.HTTPError:
        raise GuardianError("cannot reach the server; try again later", EXIT_RETRY) from None


def _bad_answer() -> GuardianError:
    return GuardianError("the server's answer was too long or too slow", EXIT_RETRY)


def _request(method: str, path: str, body: dict | None = None) -> tuple[int, dict]:
    """One request. Returns the status and the JSON object ({} if it is not one).

    httpx restarts its timeout with every received byte, also inside the headers. So the
    request runs in a thread that is given up after TIMEOUT_SECONDS in total; the thread only
    talks to the server and ends with the process.
    """
    outcome: list = []

    def work() -> None:
        try:
            outcome.append(_exchange(method, path, body))
        except Exception as error:
            outcome.append(error)

    worker = threading.Thread(target=work, daemon=True)
    worker.start()
    worker.join(TIMEOUT_SECONDS)
    if not outcome:
        raise _bad_answer()
    if isinstance(outcome[0], Exception):
        raise outcome[0]
    status, raw = outcome[0]
    try:
        answer = json.loads(raw)
    except (ValueError, RecursionError):
        answer = None
    return status, answer if isinstance(answer, dict) else {}


def _post(path: str, body: dict) -> dict:
    """POST once. Returns the JSON object of a 200 answer or raises GuardianError."""
    status, answer = _request("POST", path, body)
    if status == 200:
        return answer
    raise _refusal(status, answer.get("error"))


def _refusal(status: int, code: object) -> GuardianError:
    if 300 <= status < 400:
        return GuardianError("the server answered with a redirect; not followed", EXIT_RETRY)
    if status in (408, 429) or status >= 500:
        return GuardianError(
            f"the server is not available now (HTTP {status}); try again later",
            EXIT_RETRY,
        )
    if isinstance(code, str):
        text = _REFUSALS.get(code) or _REFUSALS.get(code.removeprefix("entitlement_"))
        if text:
            return GuardianError(text, EXIT_ACTION, refused=True)
        if code.startswith("entitlement_"):
            return GuardianError(_REFUSALS["entitlement_required"], EXIT_ACTION, refused=True)
    return GuardianError(f"the server refused the request (HTTP {status})", EXIT_ACTION)


def _register(path: str, key: str, node_id: str) -> Registration:
    answer = _post(path, {"license_key": key, "node_id": node_id})
    token = answer.get("token")
    refresh_after, expires_at = answer.get("refresh_after"), answer.get("expires_at")
    if not (
        isinstance(token, str)
        and _TOKEN.fullmatch(token)
        and _count(refresh_after)
        and _count(expires_at)
        and expires_at > _now()
    ):
        raise GuardianError("the server's answer was not understood", EXIT_RETRY)
    return Registration(key, token, node_id, refresh_after, expires_at)


# ── Commands ─────────────────────────────────────────────────────────────────


def _page_of_replaced(state: State | None) -> str:
    """What is known about the page of a registration that is about to be replaced."""
    if state is None or not state.hidden:
        return _may_be_public(state.names() if state else [])
    name = f" ({_page_url(state.slug)})" if state.slug else ""
    return f"As of the server's last answer its trust page{name} was not public."


def _replaced(store: Store, node_id: str, key: str, replace: bool) -> tuple[bool, list[str]]:
    """Whether another registration, or a damaged one, is replaced here, and what to say.

    Its key is what takes its page down, so it is not replaced silently while that may be public.
    """
    try:
        old = store.registration()
    except UnsafeModeError as error:
        # Its key may be the only copy, and it can be read again once the mode is corrected.
        state = None
        with suppress(GuardianError):
            state = store.record()
        raise GuardianError(
            f"NOT DONE: nothing was sent or changed. {_page_of_replaced(state)} {error}",
            EXIT_ACTION,
        ) from None
    except GuardianError:
        old = None  # registering again is how a damaged one is repaired
    if old is not None and (old.node_id, old.key) == (node_id, key):
        return False, []
    if old is not None:
        state = store.state(old.node_id)
        what = f"The registration stored here is of {old.node_id}."
    else:
        state = store.record()
        if state is None and not store.may_hold_key():
            return True, []  # nothing was registered here
        what = "The registration that was stored here cannot be read any more."
        if state is not None:
            what += f" It was of {state.node_id}."
    page = f"{what} {_page_of_replaced(state)}"
    if old is not None and not state.hidden and not replace:
        raise GuardianError(
            f"NOT DONE: nothing was sent or changed. {page} The key stored here takes it down: "
            "run hardshell guardian deactivate first. If the key was reissued for the same "
            "licence, or you have kept the old key, run activate again with --replace",
            EXIT_ACTION,
        )
    name = state.node_id if state else "<machine name>"
    return True, [
        f"{page} Registering again did not change that page. If the new key is of another "
        "licence or the machine name is another, only the old key takes it down: "
        f"hardshell guardian deactivate --node-id {name} --key-file -"
    ]


def activate(node_id: str, key_source: str, replace: bool = False) -> list[str]:
    if not _NODE_ID.fullmatch(node_id):
        raise GuardianError(
            "--node-id must be 4 to 128 characters of A-Z a-z 0-9 _ . : -", EXIT_ACTION
        )
    if _LICENSE_KEY.fullmatch(node_id):
        raise GuardianError("--node-id is a name you choose, not the licence key", EXIT_ACTION)
    with open_store():
        pass  # a wrong setup is reported before the key is asked for
    key = read_license_key(key_source)  # unlocked: somebody may be typing
    with open_store() as store:
        other, notes = _replaced(store, node_id, key, replace)
        state = store.state(node_id)
        registration = _register(ACTIVATE_PATH, key, node_id)
        if other:
            # The record is of another key, perhaps of another contract. Under this one the
            # machine may have a page of its own, and the old name is not its name. The names go
            # last, so that a command killed in between leaves neither a "no" nor a lost address.
            if state.names() or state.hidden:
                store.save_state(State(node_id, maybe_public=state.names()))
        store.save_registration(registration)
        if other:
            with suppress(GuardianError):  # the record above is not wrong, only more careful
                store.save_state(State(node_id, maybe_public=[]))
        else:
            store.save_state(state)
    return [
        f"Registered as {node_id}.",
        f"Registration valid until {_format_time(registration.expires_at)}; sending renews it.",
        "Next: hardshell guardian send --dry-run shows what would be sent.",
        *notes,
    ]


def _fresh_registration(store: Store) -> tuple[Registration, str | None]:
    """The stored registration, renewed when due. A failed renewal is only a note while the
    stored one is still valid; a refused one (cancelled, expired) stops the send."""
    registration = store.registration()
    now = _now()
    valid = now < registration.expires_at - TOKEN_MARGIN_SECONDS
    if valid and now < registration.refresh_after:
        return registration, None
    try:
        registration = _register(REFRESH_PATH, registration.key, registration.node_id)
        store.save_registration(registration)
    except GuardianError as error:
        if error.exit_code != EXIT_RETRY or not valid:
            raise
        return registration, f"renewal failed ({error}); using the current registration"
    return registration, None


_STILL_UNPUBLISHED = (
    "the trust page is unpublished, so --slug was not used; "
    "to show the page again run hardshell guardian publish"
)


_NAME_KEPT = (
    "--slug does not change the name of a page that already has one; to change it run "
    "hardshell guardian publish --slug <public name>, and correct --slug where send is started"
)


_NOT_USED = "--slug was not used, because it was not known whether there is a page; send again"


def _slug_in(answer: dict, name: str) -> str | None:
    slug = answer.get(name)
    return slug if isinstance(slug, str) and _SLUG.fullmatch(slug) else None


def _page_url(slug: str) -> str:
    return f"{OFFICIAL_ORIGIN}/trust/{slug}"


def _may_be_public(names: list[str]) -> str:
    if not names:
        return "A trust page may be PUBLIC now; its public name is not known here."
    return f"The trust page {' or '.join(map(_page_url, names))} may be PUBLIC now."


_HOW_TO_SETTLE = (
    "To check, open the address; the next successful hardshell guardian send also asks the "
    "server. To take the page down: hardshell guardian unpublish"
)


@dataclass
class _Attempt:
    """How far a request that may publish the page has come, for the text of a failure."""

    before: State | None = None  # set as soon as the request may have left
    names: list[str] = field(default_factory=list)
    done: str | None = None  # what the server confirmed


@contextmanager
def _may_publish(store: Store):
    """From the request to a clear answer, every way out (a lost answer, a defect, Ctrl-C) says
    that the page may be public, and leaves that on record. Only a clear no takes it back."""
    attempt = _Attempt()
    code = EXIT_RETRY
    try:
        yield attempt
        return
    except GuardianError as error:
        if attempt.before is None or attempt.done:
            raise
        if error.refused:
            with suppress(GuardianError):  # then it stays "not known"
                store.save_state(attempt.before)
            raise
        code, reason = error.exit_code, str(error)
    except KeyboardInterrupt:
        reason = "the command was interrupted"
    except Exception as error:
        reason = f"unexpected failure ({type(error).__name__})"
    if attempt.done:
        raise GuardianError(f"{attempt.done}, but {reason}. {_HOW_TO_SETTLE}", code)
    if attempt.before is None:
        raise GuardianError(f"NOT DONE: {reason}. Nothing was sent.", code)
    raise GuardianError(
        f"NOT CONFIRMED: {reason}. {_may_be_public(attempt.names)} {_HOW_TO_SETTLE}", code
    )


def _record_attempt(store: Store, state: State, slug: str | None, attempt: _Attempt) -> None:
    """Before the request: if this cannot be saved, nothing is sent."""
    doubtful = state.doubtful(slug)
    try:
        store.save_state(doubtful)
    except GuardianError as error:
        raise GuardianError(f"NOT DONE: {error}. Nothing was sent.", error.exit_code) from None
    attempt.names = doubtful.names()
    attempt.before = copy.copy(state)


def _check_slug(slug: str | None) -> None:
    if slug is not None and not _SLUG.fullmatch(slug):
        raise GuardianError(
            "--slug must be 3 to 63 characters of a-z 0-9 - and not start with -", EXIT_ACTION
        )


def _heartbeat(token: str, slug: str | None, payload: dict) -> dict:
    body = {
        "entitlement_token": token,
        "interval_seconds": INTERVAL_SECONDS,
        "posture_summary": _envelope(payload),
    }
    if slug is not None:
        body["public_slug"] = slug
    return body


def _load_payload(scan_path: Path, early_warning_path: Path, receipts_dir: Path) -> dict:
    return build_payload(
        _read_report(scan_path, "--scan"),
        _read_report(early_warning_path, "--early-warning"),
        receipts_dir,
        _now(),
    )


def _receipt_notes(payload: dict, wanted: bool) -> list[str]:
    if wanted and "remediation_receipts" not in payload:
        return ["the --remediation-dir folder could not be read; receipts are not included"]
    return []


def _slug_to_send(state: State, slug: str | None, notes: list[str]) -> str | None:
    """While the page is unpublished no name is sent, so that a timer cannot publish it again."""
    if state.maybe_public is not None:
        # Not known: only a machine that has no name yet may ask for one.
        return slug if state.slug is None else None
    if not state.unpublished:
        return slug or state.slug
    if slug is not None:
        notes.append(_STILL_UNPUBLISHED)
    return None


def dry_run(
    scan_path: Path,
    early_warning_path: Path,
    receipts_dir: Path,
    slug: str | None,
    receipts_wanted: bool = False,
) -> tuple[dict, list[str]]:
    """Everything ``send`` would send, without using the network."""
    _check_slug(slug)
    payload = _load_payload(scan_path, early_warning_path, receipts_dir)
    node_id, notes = None, _receipt_notes(payload, receipts_wanted)
    try:
        with open_store() as store:
            node_id = store.registration().node_id
            slug = _slug_to_send(store.state(node_id), slug, notes)
    except GuardianError as error:
        notes.append(str(error))
    shown = {
        "destination": OFFICIAL_ORIGIN,
        "send": {
            "path": HEARTBEAT_PATH,
            "body": _heartbeat(_NOT_SHOWN, slug, payload),
        },
        "renew_registration_when_due": {
            "path": REFRESH_PATH,
            "body": {"license_key": _NOT_SHOWN, "node_id": node_id},
        },
    }
    return shown, notes


def send(
    scan_path: Path,
    early_warning_path: Path,
    receipts_dir: Path,
    slug: str | None,
    receipts_wanted: bool = False,
) -> tuple[list[str], list[str]]:
    """Send once. Returns (output lines, notes)."""
    _check_slug(slug)
    payload = _load_payload(scan_path, early_warning_path, receipts_dir)
    notes = _receipt_notes(payload, receipts_wanted)
    with open_store() as store:
        registration, note = _fresh_registration(store)
        state = store.state(registration.node_id)
        sent_slug = _slug_to_send(state, slug, notes)
        body = _heartbeat(registration.token, sent_slug, payload)
        with _may_publish(store) if sent_slug not in (None, state.slug) else nullcontext() as new:
            if new is not None:
                _record_attempt(store, state, sent_slug, new)
            answer = _post(HEARTBEAT_PATH, body)
            if answer.get("status") != "alive":
                raise GuardianError("the server's answer was not understood", EXIT_RETRY)
        page = answer.get("page")  # missing in the answer of an older server
        name = _slug_in(answer, "public_slug") or sent_slug
        if page == "unpublished":
            if slug is not None and _STILL_UNPUBLISHED not in notes:
                notes.append(_STILL_UNPUBLISHED)
            state.settle(_slug_in(answer, "public_slug") or state.slug, unpublished=True)
        elif page == "none":
            state.settle(None)  # a name kept here from before has no page
            if slug is not None:
                notes.append(_NOT_USED if sent_slug is None else _NAME_KEPT)
        elif name is not None:
            state.settle(name)
            if slug not in (None, name):
                notes.append(_NAME_KEPT)
        elif page == "published":
            state = state.doubtful()  # public, but under a name the server did not give
        state.last_success = _now()
        store.save_state(state)
    lines = [f"Sent at {_format_time(state.last_success)}.", _page_line(state)]
    return lines, [*notes, note] if note else notes


def _how_to_publish(slug: str | None) -> str:
    return "publish" if slug else "publish --slug <public name>"


def _page_line(state: State) -> str:
    if state.maybe_public is not None:
        return f"Trust page: NOT KNOWN. {_may_be_public(state.names())} {_HOW_TO_SETTLE}"
    if state.unpublished:
        name = f"the public name {state.slug} stays reserved; " if state.slug else ""
        return f"Trust page: unpublished ({name}guardian {_how_to_publish(state.slug)} shows it)"
    if state.slug is None:
        return "Trust page: none (set a public name with send --slug)"
    return f"Trust page: {_page_url(state.slug)}"


# status asks nobody, and the page may have been changed from another machine since.
_NOT_ASKED = " (as of the last answer from the server; open it to see whether it is public now)"
_NOT_ASKED_HIDDEN = " (as of the last answer from the server)"


def status() -> list[str]:
    with open_store() as store:
        registration = store.registration()
        state = store.state(registration.node_id)
    now = _now()
    expired = " (expired; the next send renews it)" if now >= registration.expires_at else ""
    lines = [
        f"Machine: {registration.node_id}",
        f"Registration valid until: {_format_time(registration.expires_at)}{expired}",
    ]
    if state.last_success is None:
        lines.append("Last successful send: never")
    else:
        late = now - state.last_success > STALE_AFTER_SECONDS
        stale = "" if state.hidden else "; a published page shows it as stale"
        lines.append(
            f"Last successful send: {_format_time(state.last_success)}"
            + (f" (more than 61 minutes ago{stale})" if late else "")
        )
    asked = "" if state.maybe_public is not None else _NOT_ASKED
    return [*lines, _page_line(state) + (_NOT_ASKED_HIDDEN if state.hidden else asked)]


def _still_public(names: list[str]) -> str:
    urls = " or ".join(map(_page_url, names))
    page = f"The trust page {urls}" if names else "A trust page you published"
    return f"{page} must be taken as STILL PUBLIC."


@dataclass
class _Progress:
    """How far a command that takes the page down has come, for the text of a failure."""

    names: list[str] = field(default_factory=list)  # where the page is or may be
    registered: bool = False  # the registration stored here is the one in use
    done: str | None = None  # what the server confirmed
    hint: str | None = None  # one more thing to know if it fails here


_LOCAL_ONLY = "hardshell guardian deactivate --local-only"
_LOCAL_ONLY_ANYWAY = f"{_LOCAL_ONLY} --page-may-be-public"
_BY_NAME = (
    "With the licence key and the machine name it can still be taken down, also after the "
    "contract has ended; this removes the registration too: hardshell guardian deactivate "
    "--node-id <machine name> --key-file -"
)


@contextmanager
def _taking_down(command: str, by_name: bool = False):
    """Until the server gave a clear yes, every way out (a refusal, a lost answer, a wait for
    another command, a defect, Ctrl-C) says that the page must be taken as still public."""
    progress = _Progress()
    code = EXIT_RETRY
    try:
        yield progress
        return
    except GuardianError as error:
        if progress.done:
            raise
        code, reason = error.exit_code, str(error)
    except KeyboardInterrupt:
        reason = "the command was interrupted"
    except Exception as error:
        reason = f"unexpected failure ({type(error).__name__})"
    if progress.done:
        text = [f"{progress.done}, but {reason}."]
        if command == "unpublish":
            text.append("Run hardshell guardian unpublish again.")
        elif progress.registered:
            text.append(f"Files may be left here; delete them with: {_LOCAL_ONLY_ANYWAY}")
        raise GuardianError(" ".join(text), code)
    text = [f"NOT DONE: {reason}.", _still_public(progress.names)]
    if progress.registered:
        text.append("The key and registration on this machine were kept.")
    else:
        text.append("Nothing was deleted from this machine.")
    if code == EXIT_RETRY:
        text.append(f"Run hardshell guardian {command} again.")
    elif not by_name and (not progress.registered or reason == _REFUSALS["invalid_license_key"]):
        text.append(_BY_NAME)
    if progress.hint:
        text.append(progress.hint)
    raise GuardianError(" ".join(text), code)


def _needs_consent(store: Store, state: State | None) -> bool:
    """Whether --local-only deletes a key that may be needed to take a page down."""
    return (state is None or not state.hidden) and store.may_hold_key()


def _local_only(store: Store, state: State | None) -> str:
    """The command that deletes the files here, as deactivate_local will accept it."""
    return _LOCAL_ONLY_ANYWAY if _needs_consent(store, state) else _LOCAL_ONLY


def _state_or_none(store: Store, registration: Registration | None) -> State | None:
    try:
        return store.state(registration.node_id) if registration else None
    except GuardianError:
        return None


def _own_registration(store: Store) -> Registration:
    try:
        return store.registration()
    except NotRegisteredError:
        raise GuardianError(
            "there is no usable registration on this machine, so the server was not asked",
            EXIT_ACTION,
        ) from None


def _stop(path: str, key: str, node_id: str, status: str) -> dict:
    """Ask the server to take the page down."""
    try:
        answer = _post(path, {"license_key": key, "node_id": node_id})
    except GuardianError as error:
        if str(error) != _REFUSALS["node_not_activated"]:
            raise
        raise GuardianError(
            "the server has no registration with this licence key and machine name",
            error.exit_code,
        ) from None
    if answer.get("status") != status:
        raise GuardianError("the server's answer was not understood", EXIT_RETRY)
    return answer


def _save_after(store: Store, state: State, done: str) -> None:
    """The server has already acted: a failure to note it here must not hide that."""
    try:
        store.save_state(state)
    except GuardianError as error:
        raise GuardianError(f"{done}, but {error}; then run this again", error.exit_code) from None


def _open_yourself(names: list[str]) -> str:
    # At most one of them was this machine's; another machine may have a page at the others.
    return (
        "It was not known here which name the page had. Open these addresses yourself: "
        + " ".join(map(_page_url, names))
    )


def unpublish() -> tuple[list[str], str | None]:
    """Take the trust page down and keep the registration. Returns (lines, public name)."""
    with _taking_down("unpublish") as progress, open_store() as store:
        registration = _own_registration(store)
        progress.registered = True
        state = store.state(registration.node_id)
        progress.names = state.names()
        former, names = state.slug, state.names()
        answer = _stop(UNPUBLISH_PATH, registration.key, registration.node_id, "unpublished")
        progress.done = "the server unpublished the trust page"
        # Without a reserved name the old address is not this machine's any more: another one may
        # have a page there, so it is neither kept nor checked.
        state.settle(_slug_in(answer, "reserved_slug"), unpublished=True)
        _save_after(store, state, progress.done)
    lines = [f"The server unpublished the trust page of {registration.node_id}."]
    if state.slug:
        lines[0] += f" The public name {state.slug} stays reserved for you."
    elif former:
        lines.append(
            f"The public name {former} is no longer reserved for you; its address may show "
            "the page of another machine. Give a public name when you publish again; if this one "
            "is taken, choose another."
        )
    elif names:
        lines.append(_open_yourself(names))
    return [
        *lines,
        "This machine stays registered, and sending goes on without a page.",
        f"To show the page again: hardshell guardian {_how_to_publish(state.slug)}",
    ], state.slug


def publish(slug: str | None) -> tuple[list[str], str | None]:
    """Show the trust page again, or under another name. Returns (lines, public name or None)."""
    _check_slug(slug)
    with open_store() as store:
        registration = store.registration()
        state = store.state(registration.node_id)
        body = {"license_key": registration.key, "node_id": registration.node_id}
        if slug is not None:
            body["public_slug"] = slug
        with _may_publish(store) as attempt:
            _record_attempt(store, state, slug, attempt)
            try:
                answer = _post(PUBLISH_PATH, body)
            except GuardianError as error:
                if not error.refused or state.maybe_public is None:
                    raise
                raise GuardianError(
                    f"{error}. {_may_be_public(state.names())} {_HOW_TO_SETTLE}",
                    error.exit_code,
                    refused=True,
                ) from None
            published = _slug_in(answer, "public_slug")
            waiting = answer.get("status") == "waiting_for_heartbeat"
            if not waiting and (answer.get("status") != "published" or published is None):
                raise GuardianError("the server's answer was not understood", EXIT_RETRY)
            attempt.done = "the server allowed the page, so it may be PUBLIC now"
            state.settle(published or slug or state.slug)
            if state.slug is None:
                state = state.doubtful()  # the server may know a name that the next send shows
            _save_after(store, state, attempt.done)
    if waiting:
        how = "send" if state.slug else "send --slug <public name>"
        return [
            f"The page is allowed again. It appears after the next hardshell guardian {how}."
        ], None
    return [
        f"The server published the trust page: {_page_url(published)}",
        "It shows the last summary the server received; the next send brings it up to date.",
    ], published


def deactivate(
    node_id: str | None = None, key_source: str | None = None
) -> tuple[list[str], str | None]:
    """Unpublish the page and remove the registration on the server, then delete the local files.

    With a name and a key it also works for a machine whose files are gone. Nothing local is
    deleted before the server said yes: without the key nobody could take the page down.
    Returns (lines, public name if known).
    """
    by_name = node_id is not None or key_source is not None
    with _taking_down("deactivate", by_name) as progress:
        key = None
        if by_name:
            if node_id is None or key_source is None:
                raise GuardianError("--node-id and --key-file go together", EXIT_ACTION)
            if not _NODE_ID.fullmatch(node_id) or _LICENSE_KEY.fullmatch(node_id):
                raise GuardianError(
                    "--node-id must be the name of a registered machine", EXIT_ACTION
                )
            key = read_license_key(key_source)
        with open_store() as store:
            return _deactivate(store, progress, node_id, key)


def _deactivate(
    store: Store, progress: _Progress, node_id: str | None, key: str | None
) -> tuple[list[str], str | None]:
    stored = unsafe = None
    try:
        stored = store.registration()
    except UnsafeModeError as error:
        if node_id is None:
            raise
        unsafe = error
    except GuardianError:  # damaged files do not stop a removal with a name and a key
        if node_id is None:
            progress.hint = (
                "If deactivate has already succeeded here, there is nothing left to do. "
                f"To delete files left here: {_local_only(store, None)}"
            )
            _own_registration(store)
    if node_id is None:
        node_id, key = stored.node_id, stored.key
    # The same name may be registered under two licences. What is stored here, also the public
    # name, belongs to this removal only if the key is the same too.
    same_name = stored is not None and stored.node_id == node_id
    progress.registered = same_name and stored.key == key
    if progress.registered:
        try:
            state = store.state(node_id)
            progress.names = state.names()
        except GuardianError:
            state = State(node_id, maybe_public=[])
    answer = _stop(DEACTIVATE_PATH, key, node_id, "deactivated")
    progress.done = f"the server removed the registration of {node_id}"
    if answer.get("page") != "unpublished":
        if progress.registered:
            with suppress(GuardianError):
                store.save_state(state.doubtful())
        progress.done += (
            f", but did not say that the page is gone. {_still_public(progress.names)} "
            "Nothing was deleted from this machine"
        )
        raise GuardianError(progress.done, EXIT_ACTION)
    progress.done += " and unpublished its trust page"
    lines = [
        f"The server removed the registration of {node_id} and unpublished its trust page.",
        "The place in the licence is free again.",
    ]
    if progress.registered:
        state.settle(state.slug, unpublished=True)
        with suppress(GuardianError):  # so that --local-only can finish what purge cannot
            store.save_state(state)
        try:
            store.purge()
        except GuardianError as error:
            raise GuardianError(f"{lines[0]} But {error}", error.exit_code) from None
        lines.append(_DELETED)
    elif same_name:
        lines += [
            "Nothing was deleted from this machine: it is registered under the same name, but "
            "with another licence key.",
            "If that is the old key of this licence (the key was reissued), delete it here with: "
            + _local_only(store, _state_or_none(store, stored)),
            "If it belongs to another licence, that registration and its page are still active: "
            "do not delete that key, it is what takes the page down.",
        ]
    elif stored is not None:
        lines.append("Nothing was deleted from this machine: its files are not of that name.")
    elif unsafe is not None:
        lines.append(f"Nothing was deleted from this machine: {unsafe}")
    elif store.may_hold_key():
        lines.append(
            "Nothing was deleted from this machine: the registration stored here cannot be read. "
            f"If it was this one, delete it with: {_local_only(store, None)}"
        )
    else:
        lines.append(
            "Nothing was deleted from this machine: it has no usable registration. If files are "
            f"left here, delete them with: {_LOCAL_ONLY}"
        )
    if len(progress.names) > 1:
        lines.append(_open_yourself(progress.names))
        return [*lines, _NOT_CANCELLED], None
    return [*lines, _NOT_CANCELLED], next(iter(progress.names), None)


_DELETED = "Deleted from this machine: the licence key, the registration and the send record."
_NOT_CANCELLED = "This does not cancel the licence or its payment."


def deactivate_local(page_may_be_public: bool = False) -> list[str]:
    """Delete what this machine stores. The server is not contacted, so say what it keeps.

    The key stored here is what takes the page down. Unless the server's last answer was that
    there is no public page, it is deleted only if the owner said so with the extra option.
    """
    registration = state = None
    with open_store() as store:
        try:
            registration = store.registration()
            state = store.state(registration.node_id)
        except GuardianError:  # damaged files are deleted too, but the page is not known
            with suppress(GuardianError):
                record = store.record()
                state = record and record.doubtful()
        hidden = state is not None and state.hidden
        if _needs_consent(store, state) and not page_may_be_public:
            raise GuardianError(
                f"NOT DONE: nothing was deleted. {_may_be_public(state.names() if state else [])} "
                "The key stored here takes it down: run hardshell guardian deactivate (without "
                "--local-only). If the server has already confirmed that, or the page may stay "
                f"public, delete the files with: {_LOCAL_ONLY_ANYWAY}",
                EXIT_ACTION,
            )
        found = store.purge()
    if not found:
        return [f"Nothing was stored in {STATE_DIR}. The server was not contacted."]
    until = f" until {_format_time(registration.expires_at)}" if registration else ""
    name = registration.node_id if registration else state.node_id if state else "<machine name>"
    if hidden:
        page = (
            "- the last summary; as of the server's last answer there was no public trust page "
            "of this registration"
        )
    else:
        page = f"- the last summary. {_still_public(state.names() if state else [])}"
    return [
        _DELETED,
        "This machine can no longer send. The server was not contacted and still has:",
        "- this machine's name, which counts towards the number of machines of the licence",
        f"- the registration it issued, which stays valid{until}",
        page,
        "To remove them later you need the licence key: hardshell guardian deactivate "
        f"--node-id {name} --key-file <file>",
        _NOT_CANCELLED,
    ]


def _page_shown(slug: str) -> bool | None:
    """Whether strangers can open the page now. None if the answers do not settle it."""
    hidden = 0
    for path in (f"/trust/{slug}", f"/trust/{slug}.json"):
        try:
            status, answer = _request("GET", path)
        except GuardianError:
            continue
        if status == 200:
            return True
        hidden += status == 404 and answer.get("error") == "not_found"
    return False if hidden == 2 else None


def _doubt(slug: str) -> None:
    """The address can still be opened, so do not go on saying that the page is unpublished."""
    with suppress(GuardianError), open_store() as store:
        state = store.state(store.registration().node_id)
        if state.hidden:
            store.save_state(state.doubtful(slug))


def check_page(slug: str, public: bool) -> str:
    """Open the page as a stranger would, twice if a cache may still hold the old answer.
    Returns what was seen, or raises GuardianError if it is not what the server said."""
    url = _page_url(slug)
    try:
        shown = _page_shown(slug)
        if shown is not public:
            time.sleep(PAGE_CACHE_SECONDS)
            shown = _page_shown(slug)
        if shown and not public:
            _doubt(slug)
    except KeyboardInterrupt:
        seen = "was not checked to the end (interrupted)"
    except Exception as error:
        seen = f"could not be checked ({type(error).__name__})"
    else:
        if shown is public:
            return f"Checked: {url} " + ("can be opened." if public else "can no longer be opened.")
        if shown is None:
            seen = "could not be checked"
        else:
            seen = "can STILL be opened" if shown else "cannot be opened yet"
    raise GuardianError(
        f"the server accepted the change, but {url} {seen}; open it yourself in a few minutes",
        EXIT_RETRY,
    )
