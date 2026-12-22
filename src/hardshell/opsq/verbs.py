"""The verb allowlist and request validation for the ops request queue.

This module is the whole policy. A request can only name a verb from ``VERBS``
and arguments from that verb's enums; ``build_argv`` turns the pair into a fixed
argv list (never a shell string). There is no free-form argument, no path
argument and no way to add a verb from a request file or from the root config.

Never expressible here (Tier 2, owner-only): firewall/ufw/iptables/nft, sshd,
users and groups, sudoers, package install or removal, and any path outside the
HardShell tree. ``self_check`` asserts that, and the tests run it on every build.

Two verbs run a root-owned helper (``kind="helper"``) instead of the wrapper. The owner
approved them on 2026-12-13 (SOC design §3-1, SOC-A: run automatically, then report):
``runner-prune`` (stale GitHub Actions runner directories, as the runner user, only when
the runner is idle) and ``restart-container`` (one allow-listed container, only
``docker restart``). Both carry a 24 h cooldown per target and defer under host load.

``install-wheel`` (helper, no arguments; Tier 0 PR, owner review required) rebuilds the
root-owned venv ``/opt/hardshell-executor/venv`` from the production tree at its current
HEAD: refused unless that tree is clean, on ``main`` and HEAD is on ``origin/main``. The
helper leaves the opsd sandbox through ``systemd-run`` transient units (build as the tree
owner, install as root through ``install-hardshell-executor.sh --dry-run`` then for real)
and restarts the oneshot units only after this run has written its result
(docs/ops/ops-request-queue.md, install-wheel).
"""

from __future__ import annotations

import json
import re
import unicodedata
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal
from uuid import uuid4

# Same four services as the hardshell-ops wrapper's apply-compose allowlist
# (docs/ops/runbook-alerts.md, section 0). Adding one is a code change and a Tier 2 review.
COMPOSE_SERVICES = ("secfeed-autonomous-shadow", "freshrss", "umwelt-mvp", "aoi-system")
# hardshell-* timers and the services they run. The queue's own units, the broker and
# the executor are deliberately absent: a request can never restart its own gatekeeper.
TIMER_UNITS = ("hardshell-watch.timer", "hardshell-host-health.timer")
SERVICE_UNITS = ("hardshell-watch.service", "hardshell-host-health.service")
# Containers `restart-container` may restart (SOC design §1-1 P3, owner-approved 2026-12-13).
# Only `docker restart` of one of these; never recreate, pull or exec a command that changes
# anything. Adding one is a code change and an owner decision.
RESTART_CONTAINERS = ("postiz-nklfpjy8ssp6du6itxinr4jd",)
# Root-owned helper programs, installed by operations/install-hardshell-opsd.sh.
HELPERS = {
    "runner-prune": "opsd-runner-prune",
    "restart-container": "opsd-restart-container",
    "install-wheel": "opsd-install-wheel",
}
DEFAULT_HELPER_DIR = "/usr/local/libexec/hardshell"
# "Once per 24 h per cluster" (SOC design §3-1 guard): a verb + its arguments is one cluster.
DAY_SECONDS = 86_400
# install-wheel: once per 30 minutes (a failed build can be retried the same day).
INSTALL_WHEEL_COOLDOWN = 1_800

DEFAULT_WRAPPER = "/usr/local/sbin/hardshell-ops"
DEFAULT_SYSTEMCTL = "/usr/bin/systemctl"
DEFAULT_MONITORING_SCRIPT = "/home/shugo/hardshell/operations/monitoring/apply-monitoring.sh"

REQUEST_FIELDS = ("verb", "args", "requested_by", "reason", "ref")
MAX_REQUEST_BYTES = 4096
MAX_REASON = 500
MAX_REF = 200

_REQUESTED_BY = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._:@/-]{0,63}$")
_REQUEST_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{5,79}$")
_CHOICE = re.compile(r"^[a-z0-9][a-z0-9.-]{0,62}$")

# Anything that would take a verb outside "start/restart/apply a HardShell thing".
FORBIDDEN_TOKENS = frozenset(
    {
        "ufw", "iptables", "ip6tables", "nft", "firewall-cmd", "sshd", "ssh", "sudo",
        "sudoers", "visudo", "useradd", "usermod", "userdel", "groupadd", "groupmod",
        "groupdel", "adduser", "passwd", "chpasswd", "apt", "apt-get", "dpkg", "snap",
        "pip", "npm", "yum", "dnf", "rm", "chmod", "chown", "sh", "bash", "eval",
    }
)  # fmt: skip


class RequestInvalid(ValueError):  # noqa: N818 - a verdict, named like BrokerRefused
    """A request that must be rejected; ``code`` is a short stable reason."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class ArgSpec:
    name: str
    choices: tuple[str, ...]


@dataclass(frozen=True)
class VerbSpec:
    name: str
    summary: str
    kind: Literal["wrapper", "systemctl", "script", "helper"]
    # Fixed argv words placed before the validated arguments.
    fixed: tuple[str, ...]
    args: tuple[ArgSpec, ...] = ()
    timeout_seconds: int = 120
    # Characters of redacted output the requester may read back in the result file.
    # Verbs that print tree or deployment detail keep less; the audit log keeps more.
    tail_chars: int = 2000
    # Seconds before the same verb + args may run again (0 = only the hourly rate limit).
    cooldown_seconds: int = 0
    # Defer (reject with ``deferred_resource_guard``) while the host is loaded.
    resource_guard: bool = False


VERBS: dict[str, VerbSpec] = {
    spec.name: spec
    for spec in (
        VerbSpec(
            "sync-hardshell",
            "fast-forward the production tree to origin/main (auto-rollback in the wrapper)",
            "wrapper",
            ("sync-hardshell",),
            timeout_seconds=180,
            tail_chars=500,
        ),
        VerbSpec(
            "reload-alerts",
            "reload Prometheus alert rules (the wrapper runs promtool first)",
            "wrapper",
            ("reload-alerts",),
            timeout_seconds=180,
        ),
        VerbSpec(
            "apply-compose",
            "recreate one allow-listed compose service",
            "wrapper",
            ("apply-compose",),
            (ArgSpec("service", COMPOSE_SERVICES),),
            timeout_seconds=900,
        ),
        VerbSpec(
            "apply-monitoring",
            "re-run apply-monitoring.sh --apply --merge from the production tree",
            "script",
            ("--apply", "--merge"),
            timeout_seconds=600,
            tail_chars=500,
        ),
        VerbSpec(
            "timer-start",
            "start a hardshell-* timer",
            "systemctl",
            ("start",),
            (ArgSpec("timer", TIMER_UNITS),),
            timeout_seconds=60,
        ),
        VerbSpec(
            "timer-restart",
            "restart a hardshell-* timer",
            "systemctl",
            ("restart",),
            (ArgSpec("timer", TIMER_UNITS),),
            timeout_seconds=60,
        ),
        VerbSpec(
            "service-start",
            "start a hardshell-* service (waits for a oneshot to finish)",
            "systemctl",
            ("start",),
            (ArgSpec("service", SERVICE_UNITS),),
            timeout_seconds=600,
        ),
        VerbSpec(
            "service-restart",
            "restart a hardshell-* service (waits for a oneshot to finish)",
            "systemctl",
            ("restart",),
            (ArgSpec("service", SERVICE_UNITS),),
            timeout_seconds=600,
        ),
        VerbSpec(
            "runner-prune",
            "remove stale GitHub Actions runner directories (idle runner only, backup kept 7 days)",
            "helper",
            (),
            timeout_seconds=900,
            cooldown_seconds=DAY_SECONDS,
            resource_guard=True,
        ),
        VerbSpec(
            "restart-container",
            "docker restart one allow-listed container, then verify health and pm2 for 120 s",
            "helper",
            (),
            (ArgSpec("container", RESTART_CONTAINERS),),
            timeout_seconds=420,
            cooldown_seconds=DAY_SECONDS,
            resource_guard=True,
        ),
        VerbSpec(
            "install-wheel",
            "rebuild the executor venv from the clean production tree on main at HEAD"
            " (sha256-pinned wheel, dry-run first), then restart hardshell-events/opsd",
            "helper",
            (),
            # Build (300 s) + install (dry-run, real, smoke: 360 s) + events tick (150 s);
            # the transient units carry their own RuntimeMaxSec below this.
            timeout_seconds=900,
            cooldown_seconds=INSTALL_WHEEL_COOLDOWN,
            resource_guard=True,
        ),
    )
}


@dataclass(frozen=True)
class CommandPaths:
    """Absolute paths of the only executables a verb can reach (helpers: one dir, fixed names)."""

    wrapper: str = DEFAULT_WRAPPER
    systemctl: str = DEFAULT_SYSTEMCTL
    monitoring_script: str = DEFAULT_MONITORING_SCRIPT
    helper_dir: str = DEFAULT_HELPER_DIR


@dataclass(frozen=True)
class Request:
    verb: str
    args: tuple[str, ...]
    requested_by: str
    reason: str
    ref: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "verb": self.verb,
            "args": list(self.args),
            "requested_by": self.requested_by,
            "reason": self.reason,
            "ref": self.ref,
        }


def build_argv(request: Request, paths: CommandPaths | None = None) -> list[str]:
    """The fixed argv for an already validated request. Never a shell string."""
    paths = paths or CommandPaths()
    spec = VERBS[request.verb]
    if spec.kind == "helper":
        exe = f"{paths.helper_dir.rstrip('/')}/{HELPERS[spec.name]}"
    else:
        exe = {
            "wrapper": paths.wrapper,
            "systemctl": paths.systemctl,
            "script": paths.monitoring_script,
        }[spec.kind]
    return [exe, *spec.fixed, *request.args]


def cooldown_key(request: Request) -> str:
    """The cluster a cooldown applies to: the verb and its (enum) arguments."""
    return ":".join((request.verb, *request.args))


# ------------------------------------------------------------------ validation
def _reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate key")
        out[key] = value
    return out


def _no_constants(token: str) -> Any:
    raise ValueError(f"non-standard JSON constant {token}")


def _clean_text(value: Any, *, field: str, limit: int) -> str:
    if not isinstance(value, str):
        raise RequestInvalid(f"{field}_invalid")
    text = value.strip()
    if not text or len(text) > limit:
        raise RequestInvalid(f"{field}_invalid")
    # No control, format (bidi tricks), surrogate or unassigned characters.
    if any(unicodedata.category(ch).startswith("C") for ch in text):
        raise RequestInvalid(f"{field}_invalid")
    return text


def validate_request(obj: Any) -> Request:
    """Strict shape check of an already parsed request. Raises ``RequestInvalid``."""
    if not isinstance(obj, dict):
        raise RequestInvalid("schema_invalid")
    if set(obj) - set(REQUEST_FIELDS):
        raise RequestInvalid("unknown_field")
    if set(REQUEST_FIELDS) - set(obj):
        raise RequestInvalid("missing_field")
    verb = obj["verb"]
    if not isinstance(verb, str) or verb not in VERBS:
        raise RequestInvalid("verb_not_allowed")
    spec = VERBS[verb]
    args = obj["args"]
    if not isinstance(args, list) or len(args) != len(spec.args):
        raise RequestInvalid("bad_args_count")
    for value, arg_spec in zip(args, spec.args, strict=True):
        if not isinstance(value, str) or value not in arg_spec.choices:
            raise RequestInvalid("arg_not_allowed")
    requested_by = obj["requested_by"]
    if not isinstance(requested_by, str) or not _REQUESTED_BY.fullmatch(requested_by):
        raise RequestInvalid("requested_by_invalid")
    return Request(
        verb=verb,
        args=tuple(args),
        requested_by=requested_by,
        reason=_clean_text(obj["reason"], field="reason", limit=MAX_REASON),
        ref=_clean_text(obj["ref"], field="ref", limit=MAX_REF),
    )


def parse_request(data: bytes) -> Request:
    """Bytes of a request file to a ``Request``. Raises ``RequestInvalid``."""
    try:
        obj = json.loads(
            data.decode("utf-8"),
            object_pairs_hook=_reject_duplicates,
            parse_constant=_no_constants,
        )
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise RequestInvalid("invalid_json") from exc
    return validate_request(obj)


def build_request(
    verb: str, args: list[str], *, requested_by: str, reason: str, ref: str
) -> Request:
    """Client-side constructor: the same validation the root runner applies."""
    return validate_request(
        {
            "verb": verb,
            "args": list(args),
            "requested_by": requested_by,
            "reason": reason,
            "ref": ref,
        }
    )


def encode_request(request: Request) -> bytes:
    return (
        json.dumps(request.as_dict(), ensure_ascii=False, sort_keys=True, indent=2) + "\n"
    ).encode("utf-8")


# ---------------------------------------------------------------------- ids
def new_request_id(now: datetime | None = None) -> str:
    stamp = (now or datetime.now(UTC)).astimezone(UTC).strftime("%Y%m%dT%H%M%SZ")
    return f"{stamp}-{uuid4().hex[:12]}"


def valid_request_id(value: str) -> bool:
    return bool(_REQUEST_ID.fullmatch(value))


def request_id_from_name(name: str) -> str | None:
    """``<id>.json`` to ``<id>``; ``None`` for any other file name."""
    if not name.endswith(".json"):
        return None
    candidate = name[: -len(".json")]
    return candidate if valid_request_id(candidate) else None


# --------------------------------------------------------------- self check
def self_check() -> list[str]:
    """Problems with the verb table itself (empty = fine). Run by tests and ``--verify``."""
    problems: list[str] = []
    for name, spec in VERBS.items():
        if name != spec.name:
            problems.append(f"{name}: key does not match spec name")
        if spec.timeout_seconds <= 0 or spec.timeout_seconds > 3600:
            problems.append(f"{name}: timeout out of range")
        if not 0 < spec.tail_chars <= 2000:
            problems.append(f"{name}: tail_chars out of range")
        if not 0 <= spec.cooldown_seconds <= 7 * DAY_SECONDS:
            problems.append(f"{name}: cooldown out of range")
        if (spec.kind == "helper") != (name in HELPERS):
            problems.append(f"{name}: helper verbs and HELPERS must match")
        if name in HELPERS and not re.fullmatch(r"opsd-[a-z-]+", HELPERS[name]):
            problems.append(f"{name}: unsafe helper name {HELPERS[name]!r}")
        words = list(spec.fixed)
        for arg in spec.args:
            if not arg.choices:
                problems.append(f"{name}.{arg.name}: empty enum")
            for choice in arg.choices:
                if not _CHOICE.fullmatch(choice):
                    problems.append(f"{name}.{arg.name}: unsafe choice {choice!r}")
            words += list(arg.choices)
        for word in words:
            if word in FORBIDDEN_TOKENS:
                problems.append(f"{name}: forbidden word {word!r}")
            if "/" in word or word.startswith("-") and word not in {"--apply", "--merge"}:
                problems.append(f"{name}: unexpected argv word {word!r}")
    install = VERBS.get("install-wheel")
    if install is not None and (install.args or install.fixed):
        problems.append("install-wheel: must take no arguments (production tree, HEAD only)")
    restart = VERBS.get("restart-container")
    if restart is not None and [a.choices for a in restart.args] != [RESTART_CONTAINERS]:
        problems.append("restart-container: argument must be exactly RESTART_CONTAINERS")
    for unit in (*TIMER_UNITS, *SERVICE_UNITS):
        if not unit.startswith("hardshell-"):
            problems.append(f"unit outside the hardshell-* family: {unit}")
        if any(tag in unit for tag in ("opsd", "broker", "executor")):
            problems.append(f"queue/broker/executor unit must not be requestable: {unit}")
    return problems
