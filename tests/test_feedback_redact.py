"""Allowlist redaction for the feedback export: only listed fields of listed kinds leave."""

from __future__ import annotations

import math
import subprocess
from pathlib import Path

import pytest

from hardshell.feedback import redact as r

SPEC = r.obj(
    {
        "signal": r.enum("chronic_alert", "case_reversal"),
        "alertname": r.alert_name,
        "count": r.count,
        "share": r.rate,
        "advisory": r.cve,
        "product": r.product,
        "installed": r.version,
        "first_seen": r.iso_date,
        "metric": r.metric_name,
        "reason": r.reason_code,
        "age_days": r.unknown_or(r.days, ("no_release_tag",)),
    },
    optional=("metric", "reason", "age_days"),
)

GOOD = {
    "signal": "chronic_alert",
    "alertname": "HardshellAIUnavailable",
    "count": 11,
    "share": 0.25,
    "advisory": "CVE-2026-12345",
    "product": "nginx",
    "installed": "1.22.1-9+deb12u10",
    "first_seen": "2026-12-14",
    "metric": "hardshell_watch_ai_ready",
    "reason": "distro_package_unfixed; local_bind_reachable_via_tunnel",
}


def test_good_record_is_rebuilt_not_copied() -> None:
    record = dict(GOOD)
    out = r.redact(record, SPEC)
    assert out == GOOD
    assert out is not record


def test_unknown_field_fails_closed() -> None:
    with pytest.raises(r.RedactionError, match="unknown_field"):
        r.redact({**GOOD, "hostname": "web-1"}, SPEC)


def test_missing_required_field_fails() -> None:
    record = dict(GOOD)
    del record["count"]
    with pytest.raises(r.RedactionError, match="missing"):
        r.redact(record, SPEC)


def test_unknown_stays_unknown_with_a_gap_code() -> None:
    gap = {"value": "unknown", "gap": "no_release_tag"}
    assert r.redact({**GOOD, "age_days": gap}, SPEC)["age_days"] == gap
    # The source's own error text never passes as a gap.
    with pytest.raises(r.RedactionError):
        r.redact({**GOOD, "age_days": {"value": "unknown", "gap": "http://10.0.0.2 down"}}, SPEC)
    with pytest.raises(r.RedactionError, match="unknown_shape"):
        r.redact({**GOOD, "age_days": {"value": "unknown", "gap": "no_release_tag", "x": 1}}, SPEC)
    # "unknown" without the gap object is not a number either.
    with pytest.raises(r.RedactionError):
        r.redact({**GOOD, "age_days": "unknown"}, SPEC)


ADVERSARIAL = [
    ("alertname", "web-1.example.com"),
    ("alertname", "HardshellAIUnavailable on vmi123"),
    ("alertname", "NotARealAlertFromThisRepo"),
    ("count", True),
    ("count", -1),
    ("count", 1.5),
    ("count", "3"),
    ("count", 10**12),
    ("count", 10**400),
    ("share", 10**400),
    ("share", -(10**400)),
    ("share", 1.01),
    ("share", math.nan),
    ("share", math.inf),
    ("share", "0.5"),
    ("advisory", "GHSA-xxxx-yyyy-zzzz"),
    ("advisory", "CVE-2026-1234 see /home/shugo/x"),
    ("advisory", "cve-2026-12345"),
    ("product", "postiz-app"),
    ("product", "nginx "),
    ("product", "coolify-proxy-abc"),
    ("installed", "10.0.0.1"),
    ("installed", "1.2.3.4"),
    ("installed", "1.0-myhost"),
    ("installed", "1.22.1-9+deb12u10;rm"),
    ("installed", "sha256:" + "a" * 64),
    ("first_seen", "2026-13-40"),
    ("first_seen", "yesterday"),
    ("metric", "hardshell_vmi123_bytes"),
    ("metric", "node_memory_MemAvailable_bytes"),
    ("reason", "distro_backport_fixed; host web-1"),
    ("reason", "made_up_reason_code"),
    ("signal", "free text"),
]


@pytest.mark.parametrize(("field", "value"), ADVERSARIAL)
def test_adversarial_values_are_rejected(field: str, value: object) -> None:
    with pytest.raises(r.RedactionError):
        r.redact({**GOOD, field: value}, SPEC)


def test_nested_objects_and_lists_are_checked_deeply() -> None:
    spec = r.obj({"items": r.list_of(r.obj({"n": r.count}), 3)})
    assert r.redact({"items": [{"n": 1}, {"n": 2}]}, spec) == {"items": [{"n": 1}, {"n": 2}]}
    with pytest.raises(r.RedactionError, match="unknown_field"):
        r.redact({"items": [{"n": 1, "container": "db"}]}, spec)
    with pytest.raises(r.RedactionError, match="list"):
        r.redact({"items": [{"n": 1}] * 4}, spec)
    with pytest.raises(r.RedactionError):
        r.redact({"items": "1,2"}, spec)


def test_map_keys_are_validated_too() -> None:
    spec = r.map_of(r.scanner, r.count, 5)
    assert r.redact({"trivy": 3, "grype": 0}, spec) == {"grype": 0, "trivy": 3}
    with pytest.raises(r.RedactionError):
        r.redact({"trivy /home/shugo": 3}, spec)
    # Mixed key types are rejected, not a TypeError from sorting.
    with pytest.raises(r.RedactionError):
        r.redact({"trivy": 3, 1: 2}, spec)


@pytest.mark.parametrize("check", [r.rate, r.seconds, r.days, r.usd, r.count])
def test_huge_numbers_raise_redaction_error(check) -> None:
    with pytest.raises(r.RedactionError):
        check(10**400, "$")


def test_non_mapping_and_non_string_keys_fail() -> None:
    with pytest.raises(r.RedactionError):
        r.redact(["signal"], SPEC)
    with pytest.raises(r.RedactionError):
        r.redact({**GOOD, 1: "x"}, SPEC)


LEAKS = [
    "address 203.0.113.7 answered",
    "seen on 198.51.100.4.",
    "(10.0.0.1)",
    "ip=192.168.1.10,",
    "ipv6 2001:db8:0:1::5 answered",
    "see https://example.invalid/x",
    "see www.example",
    "file /home/shugo/hardshell/build/x.json",
    "file ~/secrets",
    'path="/var/lib/hardshell-shared/early-warning.json"',
    "image sha256:" + "ab" * 32,
    "digest " + "0f" * 20,
    "key SHA256:AbCdEfGhIjKlMnOpQrStUvWxYz012345",
    "key 12:34:56:78:9a:bc:de:f0:12:34:56:78:9a:bc:de:f0",
    "org 123e4567-e89b-12d3-a456-426614174000",
    "app x8k2m4n6p8q0r2t4v6w8y0z1",
    "mail someone@example.org",
    "token=abc",
    "ghp_aaaaaaaaaaaaaaaa",
    "posted in discord",
    "Orca item 99",
    "Linear issue",
    "AOI-74",
    "host vmi123",
    "host db.internal.example.net",
    "bell\x07",
    # CamelCase, case and Unicode tricks.
    "OrcaServerOOMKill fired 3 times",
    "HardshellDiscordNotifyFailing",
    "ORCA sessions",
    "\uff2f\uff52\uff43\uff41 sessions",  # full-width letters
    "Or\u200bca sessions",  # zero-width space
    "address \uff11\uff10\uff0e\uff10\uff0e\uff10\uff0e\uff11",  # full-width digits
    "file \uff0fhome\uff0fx",
    # @ and internal-looking host names.
    "ping @owner",
    "fullwidth \uff20owner",
    "db01.local answered",
    "api.internal",
    "printer.lan",
    "nas.home.arpa",
    "ip-10-0-0-1 answered",
    "srv01 answered",
    "node-3 answered",
]


@pytest.mark.parametrize("text", LEAKS)
def test_check_text_catches_leaks(text: str) -> None:
    with pytest.raises(r.RedactionError):
        r.check_text(text)


def test_check_text_accepts_plain_summary() -> None:
    text = (
        "HardshellAIUnavailable fired 11 times in 7 days (longest 138.5 h). "
        "CVE-2026-12345 in nginx 1.22.1-9+deb12u10. Fixed by #118, #119. Dedupe a1b2c3d4e5f6."
    )
    assert r.check_text(text) == text


def test_check_text_blocks_this_hosts_name(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(r, "host_terms", lambda: frozenset({"myhost"}))
    with pytest.raises(r.RedactionError, match="host_term"):
        r.check_text("seen on MyHost today")
    with pytest.raises(r.RedactionError, match="host_term"):
        r.check_text("app billing", extra_terms=("Billing",))


def test_render_validates_fields_and_output() -> None:
    spec = {"alertname": r.alert_name, "count": r.count}
    text = r.render(
        "{alertname} fired {count} times.", spec, {"alertname": "HardshellFeedGaps", "count": 3}
    )
    assert text == "HardshellFeedGaps fired 3 times."
    with pytest.raises(r.RedactionError):
        r.render("{alertname}", spec, {"alertname": "x", "count": 1})
    with pytest.raises(r.RedactionError, match="unknown_field"):
        r.render("{alertname}", spec, {"alertname": "HardshellFeedGaps", "count": 1, "host": "a"})


def test_public_safety_is_camel_case_aware() -> None:
    assert r.is_public_safe("HardshellFeedGaps fired 3 times in 7 days.")
    for text in ("CoolifyProxyDown", "ContainerOOMKilled", "postiz worker", "PAPERCLIP"):
        assert not r.is_public_safe(text), text
    assert r.words("OrcaServerOOMKill pm2 n8n") == ["orca", "server", "oom", "kill", "pm2", "n8n"]


def _git(root: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-C", str(root), "-c", "user.name=t", "-c", "user.email=t@t", *args],
        check=True,
        capture_output=True,
    )


def test_vocabulary_reads_only_files_committed_at_head(tmp_path: Path) -> None:
    rules = tmp_path / "operations" / "monitoring" / "rules"
    rules.mkdir(parents=True)
    (rules / "a.yml").write_text("- alert: CommittedAlert\n", encoding="utf-8")
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-q", "-m", "rules")
    # Edits that are not committed: a changed tracked file, a staged file, an untracked one.
    (rules / "a.yml").write_text("- alert: CommittedAlert\n- alert: EditedAlert\n", "utf-8")
    (rules / "b.yml").write_text("- alert: StagedAlert\n", encoding="utf-8")
    _git(tmp_path, "add", "operations/monitoring/rules/b.yml")
    (rules / "c.yml").write_text("- alert: UntrackedAlert\n", encoding="utf-8")
    assert r.vocabulary(tmp_path)["alerts"] == frozenset({"CommittedAlert"})


def test_vocabulary_comes_from_the_public_sources(tmp_path) -> None:
    vocab = r.vocabulary()
    assert "HardshellAIUnavailable" in vocab["alerts"]
    assert "hardshell_watch_ai_ready" in vocab["metrics"]
    assert "distro_backport_fixed" in vocab["reasons"]
    # Without the sources nothing of these kinds can be exported.
    empty = r.vocabulary(tmp_path)
    assert not any(empty.values())


def test_deny_terms_file(tmp_path) -> None:
    path = tmp_path / "deny.txt"
    path.write_text("# names\nbilling-api\n\nab\n", encoding="utf-8")
    assert r.load_deny_terms(path) == ("billing-api",)
    assert r.load_deny_terms(tmp_path / "missing") == ()
    assert r.load_deny_terms(None) == ()


def test_scrub_paths_hides_absolute_paths_only() -> None:
    from hardshell.feedback import files

    text = "[Errno 2] No such file: '/home/x/y.json' and /etc/z, see docs/a.md and https://h.io/p"
    out = files.scrub_paths(text)
    assert "/home" not in out and "/etc" not in out
    assert "docs/a.md" in out and "https://h.io/p" in out
