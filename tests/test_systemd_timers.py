"""Every timer under operations/ must schedule a first run after boot.

Incident 2026-11-26: a host drop-in did ``OnUnitInactiveSec=`` (empty) to change
the interval. In systemd an empty ``On*Sec=`` / ``OnCalendar=`` assignment
clears *all* timer triggers, so the base ``OnBootSec=2m`` was dropped and the
watch never ran again after a reboot. This test replays the base unit plus its
``*.timer.d/*.conf`` drop-ins with that semantics.
"""

from __future__ import annotations

from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
OPERATIONS = ROOT / "operations"

TRIGGER_KEYS = frozenset(
    {
        "OnActiveSec",
        "OnBootSec",
        "OnStartupSec",
        "OnUnitActiveSec",
        "OnUnitInactiveSec",
        "OnCalendar",
    }
)
# Triggers that fire without the unit having run before.
FIRST_RUN_KEYS = frozenset({"OnBootSec", "OnActiveSec", "OnCalendar"})
# Triggers relative to the last run. After a disable and re-enable without a
# reboot the last run may never happen, so they need an anchor that fires on
# enable/start (OnActiveSec) or a calendar (OnCalendar).
LAST_RUN_KEYS = frozenset({"OnUnitActiveSec", "OnUnitInactiveSec"})
ENABLE_ANCHOR_KEYS = frozenset({"OnActiveSec", "OnCalendar"})


def _timer_assignments(text: str) -> list[tuple[str, str]]:
    """Return (key, value) pairs of the [Timer] section in file order."""
    pairs: list[tuple[str, str]] = []
    section = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line[0] in "#;":
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1]
            continue
        if section != "Timer" or "=" not in line:
            continue
        key, value = line.split("=", 1)
        pairs.append((key.strip(), value.strip()))
    return pairs


def effective_triggers(sources: list[str]) -> list[tuple[str, str]]:
    """Apply systemd semantics: an empty trigger assignment clears all earlier ones."""
    triggers: list[tuple[str, str]] = []
    for text in sources:
        for key, value in _timer_assignments(text):
            if key not in TRIGGER_KEYS:
                continue
            if value == "":
                triggers.clear()
            else:
                triggers.append((key, value))
    return triggers


def _unit_sources(timer: Path) -> list[str]:
    dropin_dir = timer.with_name(timer.name + ".d")
    dropins = sorted(dropin_dir.glob("*.conf")) if dropin_dir.is_dir() else []
    return [timer.read_text()] + [p.read_text() for p in dropins]


TIMERS = sorted(OPERATIONS.rglob("*.timer"))


def test_timers_found() -> None:
    assert TIMERS, "expected timer units under operations/"


def test_every_dropin_dir_has_a_base_timer() -> None:
    for dropin_dir in OPERATIONS.rglob("*.timer.d"):
        base = dropin_dir.with_name(dropin_dir.name[: -len(".d")])
        assert base.is_file(), f"{dropin_dir} has no base unit {base.name}"


@pytest.mark.parametrize("timer", TIMERS, ids=lambda p: str(p.relative_to(ROOT)))
def test_timer_has_first_run_trigger(timer: Path) -> None:
    triggers = effective_triggers(_unit_sources(timer))
    keys = {key for key, _ in triggers}
    assert keys & FIRST_RUN_KEYS, (
        f"{timer.name}: effective triggers {triggers} have no OnBootSec/OnActiveSec/"
        "OnCalendar, so nothing runs it after boot. Repeat OnBootSec after any "
        "empty On*Sec= reset in a drop-in."
    )


@pytest.mark.parametrize("timer", TIMERS, ids=lambda p: str(p.relative_to(ROOT)))
def test_last_run_timer_has_enable_anchor(timer: Path) -> None:
    triggers = effective_triggers(_unit_sources(timer))
    keys = {key for key, _ in triggers}
    if not keys & LAST_RUN_KEYS:
        return
    assert keys & ENABLE_ANCHOR_KEYS, (
        f"{timer.name}: effective triggers {triggers} use OnUnitActiveSec/"
        "OnUnitInactiveSec but have no OnActiveSec/OnCalendar, so a re-enable "
        "without a reboot may schedule no run. Add OnActiveSec=2min."
    )


def test_watch_timer_effective_schedule() -> None:
    timer = OPERATIONS / "systemd" / "hardshell-watch.timer"
    assert effective_triggers(_unit_sources(timer)) == [
        ("OnBootSec", "2m"),
        ("OnUnitInactiveSec", "25m"),
        ("OnActiveSec", "2m"),
    ]


def test_auto_sync_timer_effective_schedule() -> None:
    timer = OPERATIONS / "systemd" / "hardshell-auto-sync.timer"
    assert effective_triggers(_unit_sources(timer)) == [
        ("OnBootSec", "3min"),
        ("OnActiveSec", "2min"),
        ("OnUnitActiveSec", "10min"),
    ]


def test_incident_dropin_is_rejected() -> None:
    base = "[Timer]\nOnBootSec=2m\nOnUnitInactiveSec=15m\n"
    broken = "[Timer]\nOnUnitInactiveSec=\nOnUnitInactiveSec=25m\n"
    triggers = effective_triggers([base, broken])
    assert triggers == [("OnUnitInactiveSec", "25m")]
    assert not {key for key, _ in triggers} & FIRST_RUN_KEYS
