"""KEV promotion in early-warning and the daily notify tier for public affected cases."""

import json
from datetime import UTC, datetime, timedelta

import httpx
import pytest

from hardshell.analysis import rules
from hardshell.early_warning import KEV_MAX_AGE, build_report
from hardshell.intel.kev import KEV_REFRESH, KEV_URL, fetch_kev_catalog
from hardshell.reporters import discord
from tests.test_early_warning import NOW, nginx_intel
from tests.test_early_warning_exposure_severity import nginx_inventory_for

ADVISORY = "CVE-2026-123007"
CATALOG = {
    "vulnerabilities": [
        {"cveID": ADVISORY, "dateAdded": "2026-12-10"},
        {"cveID": "CVE-2020-0001", "dateAdded": "2021-11-03"},
        {"cveID": "not-a-cve", "dateAdded": "2021-11-03"},
    ]
}


def kev_doc(observed_at=NOW, cves=None):
    return {
        "observed_at": observed_at.isoformat(),
        "cves": {ADVISORY: "2026-12-10"} if cves is None else cves,
    }


def report_with(severity, exposure, kev=None, packaging="official_image"):
    intel = nginx_intel()
    intel["advisories"] = [{**intel["advisories"][0], "severity": severity}]
    inventory = nginx_inventory_for(packaging, exposure=exposure)
    return build_report(intel, inventory, NOW, kev=kev)


# --- KEV promotion --------------------------------------------------------------------


def test_without_kev_a_local_medium_case_is_not_actionable():
    result = report_with("medium", "local")
    assert result["cases"][0]["status"] == "potentially_affected"
    assert "kev" not in result["cases"][0]
    assert result["status"] == "needs_review"


def test_kev_listed_case_becomes_actionable_even_when_exposure_is_local():
    result = report_with("medium", "local", kev=kev_doc())
    case = result["cases"][0]
    assert case["exposure"] == "local"
    assert case["status"] == "actionable"
    assert case["priority"] == "P1"
    assert case["kev"] is True
    assert case["kev_date_added"] == "2026-12-10"
    assert case["reason"].endswith("; kev_listed")
    assert result["status"] == "actionable"
    assert result["feed_gaps"] == []
    assert discord._actionable_cases(result) == [case]


def test_kev_case_still_gets_a_table_decision_with_the_exploit_step():
    case = report_with("medium", "local", kev=kev_doc())["cases"][0]
    decision = rules.decide(case)
    assert decision["rule"] == "nginx_official_image"
    assert decision["steps"][-1] == rules.AFTER_EXPLOIT_SIGNAL


def test_case_whose_cve_is_not_in_kev_is_untouched():
    other = kev_doc(cves={"CVE-2020-0001": "2021-11-03"})
    case = report_with("medium", "local", kev=other)["cases"][0]
    assert case["status"] == "potentially_affected"
    assert "kev" not in case


@pytest.mark.parametrize("age", [KEV_MAX_AGE + timedelta(minutes=1), timedelta(days=30)])
def test_stale_kev_catalog_promotes_nothing_and_is_a_feed_gap(age):
    result = report_with("medium", "local", kev=kev_doc(observed_at=NOW - age))
    assert result["cases"][0]["status"] == "potentially_affected"
    assert {"source": "cisa-kev", "reason": "kev_stale_or_missing"} in result["feed_gaps"]


def test_missing_kev_catalog_is_a_feed_gap_and_promotes_nothing():
    result = report_with("medium", "local", kev={"observed_at": None, "cves": {}})
    assert result["cases"][0]["status"] == "potentially_affected"
    assert any(g["reason"] == "kev_stale_or_missing" for g in result["feed_gaps"])


def test_kev_catalog_at_the_age_limit_still_counts():
    result = report_with("medium", "local", kev=kev_doc(observed_at=NOW - KEV_MAX_AGE))
    assert result["cases"][0]["status"] == "actionable"


def test_kev_does_not_promote_a_case_without_evidence():
    inventory = nginx_inventory_for("official_image", exposure="local")
    inventory["assets"][0]["observed_at"] = (NOW - timedelta(hours=3)).isoformat()
    result = build_report(nginx_intel(), inventory, NOW, kev=kev_doc())
    case = result["cases"][0]
    assert case["status"] == "needs_evidence"
    assert case["kev"] is True  # recorded for the reader, but no promotion


def test_kev_promotes_php_cases_too():
    intel = {
        "observed_at": NOW.isoformat(),
        "advisories": [
            {
                "id": ADVISORY,
                "product": "php",
                "fixed_versions": ["8.4.27"],
                "references": ["https://www.php.net/releases/8_4_27.php"],
            }
        ],
    }
    inventory = {
        "assets": [
            {
                "asset_id": "php-app",
                "product": "php",
                "version": "8.4.21",
                "image_digest": "sha256:" + "a" * 64,
                "exposure": "local",
                "observed_at": NOW.isoformat(),
            }
        ]
    }
    assert build_report(intel, inventory, NOW)["cases"][0]["status"] == "potentially_affected"
    case = build_report(intel, inventory, NOW, kev=kev_doc())["cases"][0]
    assert (case["status"], case["priority"], case["kev"]) == ("actionable", "P1", True)


def test_epss_alone_does_not_promote():
    intel = nginx_intel()
    intel["advisories"] = [{**intel["advisories"][0], "severity": "medium", "epss": 0.99}]
    result = build_report(
        intel,
        nginx_inventory_for("official_image", exposure="local"),
        NOW,
        kev=kev_doc(cves={"CVE-1-1": ""}),
    )
    assert result["cases"][0]["status"] == "potentially_affected"


# --- KEV catalog fetch -------------------------------------------------------------------


def catalog_client(calls, *, body=None, status=200):
    def handle(request):
        calls.append(str(request.url))
        return httpx.Response(status, json=CATALOG if body is None else body)

    return httpx.AsyncClient(transport=httpx.MockTransport(handle))


@pytest.mark.asyncio
async def test_fetch_kev_catalog_parses_and_caches(tmp_path):
    calls = []
    cache = tmp_path / "kev" / "kev-catalog.json"
    async with catalog_client(calls) as client:
        doc = await fetch_kev_catalog(client, cache_path=cache, now=NOW)
    assert calls == [KEV_URL]
    assert doc == {
        "observed_at": NOW.isoformat(),
        "cves": {ADVISORY: "2026-12-10", "CVE-2020-0001": "2021-11-03"},
    }
    assert json.loads(cache.read_text()) == doc
    assert cache.stat().st_mode & 0o777 == 0o600


@pytest.mark.asyncio
async def test_fresh_cache_is_used_without_a_request(tmp_path):
    cache = tmp_path / "kev.json"
    cache.write_text(json.dumps(kev_doc(observed_at=NOW - timedelta(hours=1))))
    calls = []
    async with catalog_client(calls) as client:
        doc = await fetch_kev_catalog(client, cache_path=cache, now=NOW)
    assert calls == []
    assert doc["observed_at"] == (NOW - timedelta(hours=1)).isoformat()


@pytest.mark.asyncio
async def test_old_cache_is_refetched(tmp_path):
    cache = tmp_path / "kev.json"
    cache.write_text(json.dumps(kev_doc(observed_at=NOW - KEV_REFRESH - timedelta(minutes=1))))
    calls = []
    async with catalog_client(calls) as client:
        doc = await fetch_kev_catalog(client, cache_path=cache, now=NOW)
    assert calls == [KEV_URL]
    assert doc["observed_at"] == NOW.isoformat()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "kwargs", [{"status": 503}, {"body": {"vulnerabilities": []}}, {"body": ["x"]}]
)
async def test_failed_fetch_keeps_the_old_cache_with_its_own_stamp(tmp_path, kwargs):
    old = NOW - timedelta(days=3)
    cache = tmp_path / "kev.json"
    cache.write_text(json.dumps(kev_doc(observed_at=old)))
    async with catalog_client([], **kwargs) as client:
        doc = await fetch_kev_catalog(client, cache_path=cache, now=NOW)
    assert doc["observed_at"] == old.isoformat()  # the freshness gate then rejects it
    assert json.loads(cache.read_text())["observed_at"] == old.isoformat()


@pytest.mark.asyncio
async def test_failed_fetch_without_cache_has_no_stamp(tmp_path):
    async with catalog_client([], status=500) as client:
        doc = await fetch_kev_catalog(client, cache_path=tmp_path / "none.json", now=NOW)
    assert doc == {"observed_at": None, "cves": {}}


# --- notify tier -------------------------------------------------------------------------


def tier_case(n=1, **fields):
    case = {
        "case_id": f"case-{n}",
        "advisory_id": f"CVE-2026-{100000 + n}",
        "product": "nginx",
        "asset_id": "factory-nginx",
        "installed": "1.31.10",
        "fixed": "1.31.11",
        "status": "potentially_affected",
        "priority": "P2",
        "severity": "medium",
        "exposure": "public",
    }
    case.update(fields)
    return case


def tier_report(*cases):
    return {"status": "needs_review", "cases": list(cases)}


@pytest.fixture
def posts(monkeypatch):
    sent = []

    async def fake_send(url, content):
        sent.append(content)
        return True

    monkeypatch.setenv("DISCORD_WEBHOOK_URL", "https://discord.test/webhook")
    monkeypatch.delenv("HARDSHELL_STATUS_WEBHOOK_URL", raising=False)
    monkeypatch.setattr(discord, "_send", fake_send)
    return sent


def test_tier_selects_public_affected_cases_except_low_and_minor():
    cases = [
        tier_case(1),
        tier_case(2, severity="unknown"),
        tier_case(3, severity="high"),
        tier_case(4, severity="low"),
        tier_case(5, severity="minor"),
        tier_case(6, exposure="local"),
        tier_case(7, status="actionable"),
        tier_case(8, status="needs_evidence"),
        tier_case(9, status="not_affected"),
        tier_case(10, severity=None),
    ]
    picked = [c["case_id"] for c in discord._notify_tier_cases(tier_report(*cases))]
    assert picked == ["case-1", "case-2", "case-3", "case-10"]


def test_tier_cases_are_not_actionable_and_do_not_trip_the_high_alert():
    result = report_with("medium", "public")
    assert [c["case_id"] for c in discord._notify_tier_cases(result)] == [
        result["cases"][0]["case_id"]
    ]
    assert result["status"] == "needs_review"  # HardshellActionableCase reads actionable cases
    assert discord._actionable_cases(result) == []


@pytest.mark.asyncio
async def test_tier_sends_one_message_and_dedupes_by_case_id(tmp_path, posts):
    state = tmp_path / "tier.json"
    report = tier_report(tier_case(1), tier_case(2))
    first = await discord.deliver_early_warning_notify_tier(report, "h", state_path=state, now=NOW)
    assert first["status"] == "sent" and first["ok"] is True
    assert len(posts) == 1
    assert "CVE-2026-100001" in posts[0] and "CVE-2026-100002" in posts[0]
    assert "HIGH early-warning" not in posts[0]
    # Same cases a day later: deduplicated, nothing sent.
    later = NOW + timedelta(days=2)
    again = await discord.deliver_early_warning_notify_tier(
        report, "h", state_path=state, now=later
    )
    assert again["status"] == "deduped" and len(posts) == 1
    assert json.loads(state.read_text())["case_ids"] == ["case-1", "case-2"]


@pytest.mark.asyncio
async def test_tier_sends_at_most_once_per_day(tmp_path, posts):
    state = tmp_path / "tier.json"
    await discord.deliver_early_warning_notify_tier(
        tier_report(tier_case(1)), "h", state_path=state, now=NOW
    )
    report = tier_report(tier_case(1), tier_case(2))
    soon = await discord.deliver_early_warning_notify_tier(
        report, "h", state_path=state, now=NOW + timedelta(hours=23)
    )
    assert soon["status"] == "rate_limited" and len(posts) == 1
    assert "case-2" not in json.loads(state.read_text())["case_ids"]  # still to be announced
    nextday = await discord.deliver_early_warning_notify_tier(
        report, "h", state_path=state, now=NOW + timedelta(hours=24)
    )
    assert nextday["status"] == "sent" and len(posts) == 2
    assert "CVE-2026-100002" in posts[1] and "CVE-2026-100001" not in posts[1]


@pytest.mark.asyncio
async def test_tier_lists_eight_and_keeps_the_rest_for_the_next_message(tmp_path, posts):
    state = tmp_path / "tier.json"
    report = tier_report(*[tier_case(n) for n in range(1, 11)])
    await discord.deliver_early_warning_notify_tier(report, "h", state_path=state, now=NOW)
    assert posts[0].count("CVE-2026-1000") == 8
    assert "2 more" in posts[0]
    assert len(json.loads(state.read_text())["case_ids"]) == 8
    await discord.deliver_early_warning_notify_tier(
        report, "h", state_path=state, now=NOW + timedelta(days=1)
    )
    assert "CVE-2026-100009" in posts[1] and "CVE-2026-100010" in posts[1]
    assert len(json.loads(state.read_text())["case_ids"]) == 10


@pytest.mark.asyncio
async def test_tier_is_idle_without_candidates(tmp_path, posts):
    result = await discord.deliver_early_warning_notify_tier(
        tier_report(tier_case(1, exposure="local")), "h", state_path=tmp_path / "t.json", now=NOW
    )
    assert result["status"] == "idle" and posts == []


@pytest.mark.asyncio
async def test_tier_without_webhook_sends_nothing_and_remembers_nothing(tmp_path, monkeypatch):
    monkeypatch.delenv("DISCORD_WEBHOOK_URL", raising=False)
    monkeypatch.delenv("HARDSHELL_STATUS_WEBHOOK_URL", raising=False)
    state = tmp_path / "t.json"
    result = await discord.deliver_early_warning_notify_tier(
        tier_report(tier_case(1)), "h", state_path=state, now=NOW
    )
    assert result["status"] == "skipped_unconfigured" and result["ok"] is False
    assert json.loads(state.read_text())["case_ids"] == []


@pytest.mark.asyncio
async def test_tier_failed_post_is_retried_on_the_next_run(tmp_path, monkeypatch):
    results = iter([False, True])

    async def flaky(url, content):
        return next(results)

    monkeypatch.setenv("DISCORD_WEBHOOK_URL", "https://discord.test/webhook")
    monkeypatch.setattr(discord, "_send", flaky)
    state = tmp_path / "t.json"
    report = tier_report(tier_case(1))
    failed = await discord.deliver_early_warning_notify_tier(report, "h", state_path=state, now=NOW)
    assert failed["status"] == "failed" and failed["consecutive_failures"] == 1
    assert json.loads(state.read_text())["case_ids"] == []
    retry = await discord.deliver_early_warning_notify_tier(
        report, "h", state_path=state, now=NOW + timedelta(minutes=5)
    )
    assert retry["status"] == "sent" and retry["consecutive_failures"] == 0


@pytest.mark.asyncio
async def test_tier_does_not_touch_the_high_alert_path(tmp_path, posts):
    report = tier_report(tier_case(1))
    result = await discord.deliver_early_warning(report, "h", state_path=tmp_path / "high.json")
    assert result["status"] == "idle" and posts == []  # HIGH delivery ignores tier cases
    await discord.deliver_early_warning_notify_tier(
        report, "h", state_path=tmp_path / "tier.json", now=NOW
    )
    assert len(posts) == 1
    assert not (tmp_path / "high.json").read_text().count("case-1")


def test_watch_promotes_kev_cases_and_reports_the_notify_tier_apart(tmp_path, monkeypatch):
    from typer.testing import CliRunner

    import hardshell.early_warning as warning
    from hardshell.cli import app
    from hardshell.intel import kev, vendor
    from tests.test_watch_ai import _watch_offline

    output = _watch_offline(tmp_path, monkeypatch)
    monkeypatch.setenv("HARDSHELL_HOME", str(tmp_path))
    for name in ("HARDSHELL_PUSHGATEWAY_URL", "HARDSHELL_STATUS_WEBHOOK_URL"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("DISCORD_WEBHOOK_URL", "https://discord.test/webhook")
    sent = []

    async def fake_send(url, content):
        sent.append(content)
        return True

    monkeypatch.setattr(discord, "_send", fake_send)
    now = datetime.now(UTC).isoformat()
    advisories = [
        {
            "id": cve,
            "product": "php",
            "fixed_versions": ["8.4.27"],
            "references": ["https://www.php.net/releases/8_4_27.php"],
        }
        for cve in ("CVE-2000-10001", "CVE-2000-10002")
    ]
    assets = [
        {"asset_id": name, "product": "php", "version": "8.4.21", "exposure": exposure}
        | {"observed_at": now, "image_digest": "sha256:" + "a" * 64}
        for name, exposure in (("edge", "public"), ("inner", "local"))
    ]

    async def intel(**kwargs):
        return {"advisories": advisories, "gaps": [], "observed_at": now}

    async def catalog(*_a, **_k):
        return {"observed_at": now, "cves": {"CVE-2000-10002": "2026-12-10"}}

    monkeypatch.setattr(vendor, "fetch_php", intel)
    monkeypatch.setattr(kev, "fetch_kev_catalog", catalog)
    monkeypatch.setattr(warning, "collect_inventory", lambda **_: {"assets": assets, "gaps": []})
    result = CliRunner().invoke(app, ["watch", "-o", str(output)])
    assert result.exit_code == 0, result.output
    report = json.loads(output.read_text())
    by_key = {(c["asset_id"], c["advisory_id"]): c for c in report["cases"]}
    # public php with a same-branch fix is already actionable; KEV adds the local one.
    assert by_key["edge", "CVE-2000-10001"]["status"] == "actionable"
    assert by_key["inner", "CVE-2000-10001"]["status"] == "potentially_affected"
    assert by_key["inner", "CVE-2000-10002"]["status"] == "actionable"
    assert by_key["inner", "CVE-2000-10002"]["reason"].endswith("kev_listed")
    assert report["notification"]["status"] == "sent"
    # No case is public and merely affected here, so the tier stays idle and apart.
    assert report["notify_tier"]["tier"] == "notify"
    assert report["notify_tier"]["status"] == "idle"
    assert len(sent) == 1 and "HIGH early-warning" in sent[0]
