"""Allowlist redaction for everything the feedback loop exports (stdlib only).

Same rule as ``hardshell.analysis.triage.model_state``: nothing is copied from the input.
Each exported record is rebuilt from fields named in a spec, and each value must pass a
validator for its kind. A key that is not in the spec, a value of the wrong kind or a
validator miss raises :class:`RedactionError`; callers drop the record (fail closed).

What may leave the host (and nothing else):
  counts, rates, durations, ISO dates and times, public advisory IDs (CVE), product names
  from a fixed list and their versions, HardShell's own alert, metric, reason, scanner and
  signal names, conventional-commit scopes, and pull request or issue numbers of the public
  repository.

Free text never passes. Titles and bodies are rendered from the fixed templates below with
validated values, and the rendered text is checked once more against deny patterns
(addresses, URLs, paths, digests, fingerprints, UUIDs, long random tokens, "@", host and
internal domain names, tracker references, this host's own name). The check runs on the
NFKC form of the text and also on its words split at CamelCase boundaries, so a name such
as ``SomeTrackerAlert`` is caught like ``some tracker alert``. That second check is a safety
net, not the mechanism.
"""

from __future__ import annotations

import math
import os
import re
import socket
import subprocess
import unicodedata
from collections.abc import Callable, Iterable, Mapping
from datetime import date, datetime
from functools import lru_cache
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[3]

MAX_COUNT = 10**9
MAX_SECONDS = 10 * 366 * 86_400.0
MAX_DAYS = 3660.0
MAX_USD = 1_000_000.0

CVE_RE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}")
# Upstream version, optionally a Debian/Ubuntu revision. At most three dotted parts, so a
# value can never look like an IPv4 address.
VERSION_RE = re.compile(
    r"[0-9]{1,6}\.[0-9]{1,6}(?:\.[0-9]{1,6})?"
    r"(?:-[0-9]{1,4}(?:\+deb[0-9]{1,2}u[0-9]{1,3}|ubuntu[0-9]{1,2}(?:\.[0-9]{1,3}){0,2})?)?"
)
DATE_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
TIME_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
DEDUPE_RE = re.compile(r"[0-9a-f]{12}")
ALERT_RE = re.compile(r"[A-Z][A-Za-z0-9]{2,63}")
METRIC_RE = re.compile(r"hardshell_[a-z0-9_]{2,80}")
CODE_RE = re.compile(r"[a-z][a-z0-9]*(?:_[a-z0-9]+)+")
SEMVER_RE = re.compile(r"v?[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}")

# Product names a summary may carry. A product outside this list is rejected, so an image or
# container name cannot pass as a product.
PRODUCTS = frozenset(
    {
        "apache",
        "caddy",
        "containerd",
        "coolify",
        "curl",
        "docker",
        "git",
        "glibc",
        "grafana",
        "linux",
        "mariadb",
        "mysql",
        "nginx",
        "node",
        "ollama",
        "openssh",
        "openssl",
        "php",
        "postgres",
        "prometheus",
        "python",
        "redis",
        "runc",
        "sudo",
        "traefik",
    }
)
SCANNERS = frozenset(
    {
        "agent-registry",
        "grype",
        "lynis",
        "nuclei",
        "runtime-eol",
        "ssl",
        "system",
        "trivy",
        "trivy-image",
    }
)
AI_PROVIDERS = frozenset({"jev", "llm"})
# Conventional-commit scopes of this repository.
SCOPES = frozenset(
    {
        "ai",
        "broker",
        "ci",
        "cli",
        "docs",
        "early-warning",
        "executor",
        "feedback",
        "install",
        "monitoring",
        "opsd",
        "opsq",
        "posture",
        "release",
        "remediate",
        "rsi",
        "scanners",
        "share",
        "triage",
        "watch",
    }
)

# Patterns that must never appear in exported text, whatever produced it.
DENY_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("ipv4", re.compile(r"(?<![0-9])(?<![0-9]\.)[0-9]{1,3}(?:\.[0-9]{1,3}){3}(?![0-9]|\.[0-9])")),
    ("ipv6", re.compile(r"(?i)(?<![0-9a-f:])(?:[0-9a-f]{1,4}:){3,7}[0-9a-f]{0,4}|::[0-9a-f]")),
    ("url", re.compile(r"(?i)\b[a-z][a-z0-9+.-]*://|\bwww\.")),
    (
        "path",
        re.compile(
            r"(?:^|(?<=[\s\"'`(=:]))(?:~/|/(?:home|root|var|etc|srv|opt|tmp|usr|run|mnt|data|"
            r"proc|sys|dev)\b)"
        ),
    ),
    ("digest", re.compile(r"(?i)\bsha(?:1|256|384|512):|\b[0-9a-f]{32,}\b")),
    ("fingerprint", re.compile(r"(?i)\b(?:[0-9a-f]{2}:){7,}[0-9a-f]{2}\b|SHA256:[A-Za-z0-9+/]")),
    (
        "uuid",
        re.compile(r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b"),
    ),
    # Mixed letters and digits, 20+ characters: Coolify ids, cuid/ULID, API tokens.
    (
        "token",
        re.compile(r"(?i)\b(?=[a-z0-9_-]*[0-9])(?=[a-z0-9_-]*[a-z])[a-z0-9_-]{20,}\b"),
    ),
    # E-mail addresses and @mentions alike.
    ("at_sign", re.compile(r"@")),
    (
        "secret",
        re.compile(
            r"(?i)\b(?:gh[pousr]_|github_pat_|sk-|xox[abpr]-|AKIA)|"
            r"\b(?:token|secret|password|passwd|api[_-]?key|cookie)\s*[=:]"
        ),
    ),
    ("tracker", re.compile(r"(?i)\bAOI-[0-9]+\b")),
    # Provider host names and names that look like a machine: vmi123, ip-10-0-0-1, srv01.
    (
        "hostname",
        re.compile(
            r"(?i)\bvmi[0-9]+\b|\bcontabo\b|\bip(?:-[0-9]{1,3}){4}\b|"
            r"\b(?:srv|server|host|node|vm|vps|db|web|worker|k8s|kube)[-_]?[0-9]+\b"
        ),
    ),
    # Any dotted name: public domains, internal ones (.local, .internal, .lan, .corp, .svc,
    # .home.arpa) and bare host.domain pairs. Templates never contain one.
    ("fqdn", re.compile(r"(?i)\b[a-z][a-z0-9-]*(?:\.[a-z0-9-]+)*\.[a-z][a-z0-9-]*\b")),
)
# Whole words (after CamelCase splitting) that never leave: chat and tracker services, and
# the provider name. Case-insensitive.
DENY_WORDS = frozenset({"orca", "discord", "linear", "contabo"})
# Words that name the operator's own stack or a host condition. Text holding one is fine
# for the private business repository but never for the public one (``is_public_safe``),
# and the queue routes such signals to the business repository.
STACK_WORDS = frozenset(
    {
        "orca",
        "discord",
        "linear",
        "contabo",
        "coolify",
        "postiz",
        "paperclip",
        "oom",
        "oomkill",
        "oomkilled",
        "n8n",
        "pm2",
        "slack",
        "telegram",
        "tailscale",
        "jev",
    }
)
MAX_TEXT = 8000


class RedactionError(ValueError):
    """A value is not allowed to leave the host. The caller must drop the whole record."""


Validator = Callable[[Any, str], Any]


def _fail(path: str, why: str) -> RedactionError:
    return RedactionError(f"untrusted_export:{path}:{why}")


# --- vocabulary from the public repository ---------------------------------------------------


@lru_cache(maxsize=4)
def vocabulary(root: Path = REPO_ROOT) -> dict[str, frozenset[str]]:
    """HardShell's own names, read from the files committed at HEAD of this repository.

    A name is exportable only if the committed public source already defines it: an
    uncommitted or untracked edit in the working tree adds nothing. Without git, or outside
    a checkout, the sets are empty, so these fields are rejected (fail closed).
    """
    alerts: set[str] = set()
    metrics: set[str] = set()
    codes: set[str] = set()
    # Only this checkout's own repository: a directory without .git (even one inside some
    # other repository) yields nothing.
    tree = _head_files(root) if (root / ".git").exists() else frozenset()
    for name in sorted(tree):
        if name.startswith("operations/monitoring/rules/") and name.endswith(".yml"):
            text = _head_text(root, name)
            alerts.update(re.findall(r"^\s*-?\s*alert:\s*([A-Z][A-Za-z0-9]+)\s*$", text, re.M))
            metrics.update(METRIC_RE.findall(text))
        elif name == "bin/metrics.sh" or (
            name.startswith("src/hardshell/") and name.endswith(".py")
        ):
            metrics.update(METRIC_RE.findall(_head_text(root, name)))
    for name in ("early_warning.py", "analysis/triage.py", "analysis/budget.py"):
        text = _head_text(root, f"src/hardshell/{name}")
        # String literals made only of reason codes, alone or joined by "; ".
        for literal in re.findall(r"\"([a-z0-9_; ]+)\"|'([a-z0-9_; ]+)'", text):
            for part in "".join(literal).split(";"):
                if CODE_RE.fullmatch(part.strip()):
                    codes.add(part.strip())
    return {
        "alerts": frozenset(a for a in alerts if ALERT_RE.fullmatch(a)),
        "metrics": frozenset(m for m in metrics if METRIC_RE.fullmatch(m)),
        "reasons": frozenset(c for c in codes if len(c) <= 64),
    }


def _git(root: Path, *args: str) -> str | None:
    try:
        done = subprocess.run(
            ["git", "-c", f"safe.directory={root}", "-C", str(root), *args],
            capture_output=True,
            timeout=60,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if done.returncode != 0:
        return None
    return done.stdout.decode("utf-8", "replace")


def _head_files(root: Path) -> frozenset[str]:
    """Paths of the files committed at HEAD (not the index, not the working tree)."""
    out = _git(root, "ls-tree", "-r", "--name-only", "-z", "HEAD")
    return frozenset(p for p in (out or "").split("\0") if p)


def _head_text(root: Path, name: str) -> str:
    return _git(root, "show", f"HEAD:{name}") or ""


@lru_cache(maxsize=1)
def host_terms() -> frozenset[str]:
    """This host's own names; text containing any of them never leaves."""
    terms = set()
    for value in (socket.gethostname(), socket.getfqdn(), os.environ.get("USER", "")):
        for part in re.split(r"[.\s]", value or ""):
            if len(part) >= 4 and part.lower() not in {"localhost", "local", "localdomain"}:
                terms.add(part.lower())
    return frozenset(terms)


# --- scalar validators -----------------------------------------------------------------------


def count(value: Any, path: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= MAX_COUNT:
        raise _fail(path, "count")
    return value


def _number(value: Any, path: str, low: float, high: float, kind: str, digits: int = 4) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise _fail(path, kind)
    # Bounds first: a huge int would overflow math.isfinite and float().
    if not low <= value <= high or not math.isfinite(value):
        raise _fail(path, kind)
    return round(float(value), digits)


def rate(value: Any, path: str) -> float:
    return _number(value, path, 0.0, 1.0, "rate")


def seconds(value: Any, path: str) -> float:
    return _number(value, path, 0.0, MAX_SECONDS, "seconds")


def days(value: Any, path: str) -> float:
    return _number(value, path, 0.0, MAX_DAYS, "days")


def usd(value: Any, path: str) -> float:
    return _number(value, path, 0.0, MAX_USD, "usd", 6)


def _pattern(regex: re.Pattern[str], kind: str, max_len: int = 64) -> Validator:
    def check(value: Any, path: str) -> str:
        if not isinstance(value, str) or len(value) > max_len or not regex.fullmatch(value):
            raise _fail(path, kind)
        return value

    return check


cve = _pattern(CVE_RE, "cve", 32)
version = _pattern(VERSION_RE, "version", 40)
dedupe_key = _pattern(DEDUPE_RE, "dedupe_key", 12)
semver = _pattern(SEMVER_RE, "semver", 16)


def iso_date(value: Any, path: str) -> str:
    if not isinstance(value, str) or not DATE_RE.fullmatch(value):
        raise _fail(path, "date")
    try:
        date.fromisoformat(value)
    except ValueError as exc:
        raise _fail(path, "date") from exc
    return value


def iso_time(value: Any, path: str) -> str:
    if not isinstance(value, str) or not TIME_RE.fullmatch(value):
        raise _fail(path, "time")
    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise _fail(path, "time") from exc
    return value


def enum(*allowed: str) -> Validator:
    values = frozenset(allowed)

    def check(value: Any, path: str) -> str:
        if not isinstance(value, str) or value not in values:
            raise _fail(path, "enum")
        return value

    return check


def member(name: str, values: frozenset[str]) -> Validator:
    def check(value: Any, path: str) -> str:
        if not isinstance(value, str) or value not in values:
            raise _fail(path, name)
        return value

    return check


product = member("product", PRODUCTS)
scanner = member("scanner", SCANNERS)
ai_provider = member("ai_provider", AI_PROVIDERS)
scope = member("scope", SCOPES)


def alert_name(value: Any, path: str) -> str:
    return member("alert_name", vocabulary()["alerts"])(value, path)


def metric_name(value: Any, path: str) -> str:
    return member("metric_name", vocabulary()["metrics"])(value, path)


def reason_code(value: Any, path: str) -> str:
    """One early-warning reason, or several joined by '; ' as cases store them."""
    known = vocabulary()["reasons"]
    if not isinstance(value, str) or len(value) > 256:
        raise _fail(path, "reason")
    parts = value.split("; ")
    if not parts or any(p not in known for p in parts):
        raise _fail(path, "reason")
    return value


def issue_number(value: Any, path: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 < value < 10**7:
        raise _fail(path, "issue_number")
    return value


# --- containers ------------------------------------------------------------------------------


UNKNOWN = "unknown"


def unknown_or(validator: Validator, gaps: Iterable[str]) -> Validator:
    """``{"value": "unknown", "gap": <code>}`` or a value that passes ``validator``.

    Unknown stays unknown: it is never turned into zero or into a good value. The gap is a
    code from a fixed list, never the source's error text.
    """
    gap = enum(*gaps)

    def check(value: Any, path: str) -> Any:
        if isinstance(value, Mapping) and value.get("value") == UNKNOWN:
            if set(value) != {"value", "gap"}:
                raise _fail(path, "unknown_shape")
            return {"value": UNKNOWN, "gap": gap(value["gap"], f"{path}.gap")}
        return validator(value, path)

    return check


def obj(spec: Mapping[str, Validator], optional: Iterable[str] = ()) -> Validator:
    """A mapping with exactly the keys of ``spec`` (``optional`` ones may be absent)."""
    may_skip = frozenset(optional)

    def check(value: Any, path: str) -> dict[str, Any]:
        if not isinstance(value, Mapping):
            raise _fail(path, "object")
        for key in value:
            if not isinstance(key, str) or key not in spec:
                raise _fail(f"{path}.{key!s}"[:120], "unknown_field")
        out = {}
        for key, validator in spec.items():
            if key not in value:
                if key in may_skip:
                    continue
                raise _fail(f"{path}.{key}", "missing")
            out[key] = validator(value[key], f"{path}.{key}")
        return out

    return check


def list_of(validator: Validator, max_items: int) -> Validator:
    def check(value: Any, path: str) -> list[Any]:
        if not isinstance(value, list | tuple) or len(value) > max_items:
            raise _fail(path, "list")
        return [validator(item, f"{path}[{i}]") for i, item in enumerate(value)]

    return check


def map_of(key: Validator, val: Validator, max_items: int) -> Validator:
    def check(value: Any, path: str) -> dict[Any, Any]:
        if not isinstance(value, Mapping) or len(value) > max_items:
            raise _fail(path, "map")
        # Validate every key before sorting: mixed key types cannot be compared.
        items = [(key(k, f"{path}<key>"), v) for k, v in value.items()]
        return {k: val(v, f"{path}.{k}") for k, v in sorted(items)}

    return check


def nullable(validator: Validator) -> Validator:
    def check(value: Any, path: str) -> Any:
        return None if value is None else validator(value, path)

    return check


def redact(value: Any, spec: Validator, path: str = "$") -> Any:
    """Rebuild ``value`` through ``spec``; raises :class:`RedactionError` on anything else."""
    return spec(value, path)


# --- text ------------------------------------------------------------------------------------


def words(text: str) -> list[str]:
    """Lower-case words of the NFKC form of ``text``, split at CamelCase boundaries.

    ``OrcaServerOOMKill`` gives ``orca server oom kill``; ``pm2`` and ``n8n`` stay whole.
    """
    text = unicodedata.normalize("NFKC", text)
    text = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1 \2", text)
    text = re.sub(r"([a-z])([A-Z])", r"\1 \2", text)
    return re.findall(r"[a-z0-9]+", text.lower())


def check_text(text: str, extra_terms: Iterable[str] = ()) -> str:
    """Raise if ``text`` holds anything on the deny list or one of this host's names.

    Every check runs on the NFKC form, so full-width or compatibility characters cannot
    hide a match. The text is returned unchanged.
    """
    if not isinstance(text, str) or len(text) > MAX_TEXT:
        raise _fail("text", "length")
    normal = unicodedata.normalize("NFKC", text)
    if any(ch != "\n" and unicodedata.category(ch) in ("Cc", "Cf") for ch in normal):
        raise _fail("text", "control_character")
    for name, pattern in DENY_PATTERNS:
        if pattern.search(normal):
            raise _fail("text", name)
    if DENY_WORDS.intersection(words(normal)):
        raise _fail("text", "tracker")
    lowered = normal.lower()
    for term in (*host_terms(), *_EXTRA_TERMS, *(t.lower() for t in extra_terms)):
        if term and term in lowered:
            raise _fail("text", "host_term")
    return text


def is_public_safe(text: str) -> bool:
    """True if ``text`` names nothing of the operator's stack (``STACK_WORDS``).

    Used for the public repository only, on top of ``check_text``.
    """
    return not STACK_WORDS.intersection(words(text))


_EXTRA_TERMS: tuple[str, ...] = ()
DEFAULT_DENY_TERMS = (
    Path(os.environ.get("HOME", "/nonexistent")) / ".config/hardshell-feedback/deny-terms.txt"
)


def use_deny_terms(terms: Iterable[str]) -> None:
    """Make ``check_text`` reject these names for the rest of the process."""
    global _EXTRA_TERMS
    _EXTRA_TERMS = tuple(t.lower() for t in terms if t)


def load_deny_terms(path: Path | None) -> tuple[str, ...]:
    """Optional local list of extra names (container, app, org) that must never be exported."""
    if path is None or not path.exists():
        return ()
    terms = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and len(line) >= 3:
            terms.append(line)
    return tuple(terms)


def render(template: str, spec: Mapping[str, Validator], fields: Mapping[str, Any]) -> str:
    """Fill a fixed template with validated fields, then check the result as text.

    Lists are joined with ", ". The template itself is code in this repository; no field is
    ever used as a template.
    """
    clean = obj(spec)(fields, "$fields")
    values = {
        key: ", ".join(_show(v) for v in value) if isinstance(value, list) else _show(value)
        for key, value in clean.items()
    }
    return check_text(template.format_map(values))


def _show(value: Any) -> str:
    if isinstance(value, Mapping) and value.get("value") == UNKNOWN:
        return "unknown"
    if isinstance(value, float):
        return f"{value:g}"
    if isinstance(value, int) and not isinstance(value, bool):
        return str(value)
    return str(value)
