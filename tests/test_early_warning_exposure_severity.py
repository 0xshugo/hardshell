"""Exposure classes, official-image backport label, unknown severity, PHP fix availability."""

from pathlib import Path

import pytest

from hardshell.analysis import rules
from hardshell.early_warning import (
    HTTP_CONTAINER_PORTS,
    _asset_exposure,
    _exposure_class,
    _exposure_context,
    build_report,
)
from hardshell.intel.vendor import fetch_nginx, nginx_advisories
from tests.test_early_warning import NGINX_ADVISORY_HTML, NOW, nginx_intel

# --- _exposure_class ------------------------------------------------------------------


@pytest.mark.parametrize(
    ("published", "expected"),
    [
        ([], "none"),
        (["127.0.0.1:8095->8080/tcp"], "loopback_only"),
        (["::1:8095->8080/tcp"], "loopback_only"),
        (["10.0.0.5:80->80/tcp"], "private_network"),
        (["172.16.4.2:80->80/tcp"], "private_network"),
        (["192.168.1.9:80->80/tcp"], "private_network"),
        (["100.94.245.115:6001->8080/tcp"], "private_network"),  # Tailscale
        (["100.64.0.1:80->80/tcp"], "private_network"),
        (["100.127.255.254:80->80/tcp"], "private_network"),
        (["fd7a:115c:a1e0::1:80->80/tcp"], "private_network"),  # Tailscale ULA
        (["100.128.0.1:80->80/tcp"], "public"),  # just outside 100.64.0.0/10
        (["62.72.47.100:443->443/tcp"], "public"),
        (["0.0.0.0:8080->8080/tcp"], "public"),
        ([":::8080->8080/tcp"], "public"),
        (["not-an-ip:80->80/tcp"], "public"),  # unparsable: fail towards urgency
        (["127.0.0.1:1->1/tcp", "100.94.245.115:2->2/tcp"], "private_network"),
        (["127.0.0.1:1->1/tcp", "62.72.47.100:2->2/tcp"], "public"),
    ],
)
def test_exposure_class(published, expected):
    assert _exposure_class(published) == expected


def test_exposure_class_container_port_filter():
    published = ["0.0.0.0:9000->9000/tcp", "127.0.0.1:8080->80/tcp"]
    assert _exposure_class(published) == "public"
    assert _exposure_class(published, container_ports=HTTP_CONTAINER_PORTS) == "loopback_only"
    assert _exposure_class(["0.0.0.0:80->80/tcp"], container_ports=HTTP_CONTAINER_PORTS) == "public"


def test_nginx_on_nonstandard_port_published_globally_is_public():
    ports = {"8080/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8080"}]}
    assert _asset_exposure("n", ports) == "public"


def test_php_keeps_the_http_port_filter():
    ports = {"9000/tcp": [{"HostIp": "0.0.0.0", "HostPort": "9000"}]}
    assert _asset_exposure("p", ports, container_ports=HTTP_CONTAINER_PORTS) == "local"


@pytest.mark.parametrize("host_ip", ["127.0.0.1", "10.1.2.3", "100.94.245.115", "192.168.0.4"])
def test_loopback_private_and_tailscale_are_never_public(host_ip):
    ports = {"80/tcp": [{"HostIp": host_ip, "HostPort": "80"}]}
    assert _asset_exposure("n", ports) == "local"


def test_unreadable_ports_stay_unknown(monkeypatch):
    monkeypatch.setattr("hardshell.early_warning._docker_ports", lambda name: None)
    assert _asset_exposure("n") == "unknown"


def test_tailscale_bind_is_not_labelled_public_listener():
    asset = {
        "asset_id": "coolify",
        "exposure": "local",
        "published": ["100.94.245.115:6001->8080/tcp", "100.94.245.115:8300->8080/tcp"],
    }
    context = _exposure_context(asset, set(), {})
    assert context["summary"] != "public_listener"
    assert context["summary"] == "local_only"
    assert context["published"] == asset["published"]


def test_public_nonstandard_port_context_is_public_listener():
    asset = {
        "asset_id": "edge",
        "exposure": "public",
        "published": ["0.0.0.0:8080->8080/tcp"],
        "networks": ["x"],
        "routing_labels": [],
    }
    context = _exposure_context(asset, set(), {})
    assert context["summary"] == "public_listener"
    assert context["host_bindings"] == "public"


# --- official image: no distro backport token --------------------------------------------


def nginx_inventory_for(packaging, *, exposure="public"):
    return {
        "assets": [
            {
                "asset_id": "factory-nginx",
                "product": "nginx",
                "version": "1.29.3",
                "image_digest": "sha256:" + "c" * 64,
                "image_ref": "nginx:1.29.3",
                "packaging": packaging,
                "exposure": exposure,
                "observed_at": NOW.isoformat(),
            }
        ],
        "gaps": [],
    }


def test_official_image_case_has_no_distro_backport_token():
    case = build_report(nginx_intel(), nginx_inventory_for("official_image"), NOW)["cases"][0]
    assert case["reason"] == "nginx_upstream_version_in_vulnerable_range"
    assert rules.vendor_backport(case) == "n/a_official_upstream"
    assert rules.decide(case)["rule"] == "nginx_official_image"


def test_embedded_image_case_keeps_distro_backport_token():
    case = build_report(nginx_intel(), nginx_inventory_for("embedded"), NOW)["cases"][0]
    assert "distro_backport_unverified" in case["reason"]
    assert rules.vendor_backport(case) == "unverified"
    assert rules.decide(case)["rule"] == "nginx_embedded"


def test_stored_official_case_with_legacy_reason_still_matches_the_table():
    case = {
        "product": "nginx",
        "packaging": "official_image",
        "status": "potentially_affected",
        "exposure": "local",
        "reason": "nginx_upstream_version_in_vulnerable_range; distro_backport_unverified",
    }
    assert rules.decide(case)["rule"] == "nginx_official_image"


# --- unknown severity ----------------------------------------------------------------------

UNLABELLED_HTML = NGINX_ADVISORY_HTML.replace("Severity: <b>major</b><br>", "")
ODD_LABEL_HTML = NGINX_ADVISORY_HTML.replace("<b>major</b>", "<b>important</b>")


@pytest.mark.parametrize("html", [UNLABELLED_HTML, ODD_LABEL_HTML])
def test_unparsable_severity_is_unknown_not_medium(html):
    assert "Severity" not in UNLABELLED_HTML
    advisories = nginx_advisories(html)
    assert [a["severity"] for a in advisories] == ["unknown"]


def test_parsed_severity_is_unchanged():
    assert nginx_advisories(NGINX_ADVISORY_HTML)[0]["severity"] == "major"


@pytest.mark.asyncio
async def test_unparsable_severity_raises_a_feed_gap():
    """A Severity label is on the page but its value is unreadable: layout drift -> gap."""
    import httpx

    def handle(request):
        return httpx.Response(200, text=ODD_LABEL_HTML)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handle)) as client:
        feed = await fetch_nginx(client)
    assert feed["advisories"][0]["severity"] == "unknown"
    gaps = [g for g in feed["gaps"] if g["reason"] == "nginx_severity_unparsed"]
    assert gaps
    assert gaps[0]["advisory_ids"] == ["CVE-2026-123007"]


@pytest.mark.asyncio
async def test_labelled_advisories_raise_no_severity_gap():
    import httpx

    def handle(request):
        return httpx.Response(200, text=NGINX_ADVISORY_HTML)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handle)) as client:
        feed = await fetch_nginx(client)
    assert feed["gaps"] == []


def severity_case(advisory_fields):
    intel = nginx_intel()
    advisory = dict(intel["advisories"][0])
    advisory.pop("severity", None)
    advisory.update(advisory_fields)
    intel["advisories"] = [advisory]
    return build_report(intel, nginx_inventory_for("official_image"), NOW)["cases"][0]


def test_missing_severity_on_a_public_asset_is_unknown_and_not_actionable():
    case = severity_case({})
    assert case["severity"] == "unknown"
    assert case["status"] == "potentially_affected"
    assert case["priority"] == "P2"


def test_actionable_severity_set_is_unchanged():
    # public + affected: only critical/major/high are actionable; medium/unknown are not.
    for severity, status in [
        ("critical", "actionable"),
        ("major", "actionable"),
        ("high", "actionable"),
        ("medium", "potentially_affected"),
        ("low", "potentially_affected"),
        ("unknown", "potentially_affected"),
    ]:
        assert severity_case({"severity": severity})["status"] == status, severity


# --- PHP: fixed versions, published_at, fix availability ----------------------------------

PHP_STAMP = "2026-10-21T00:00:00+00:00"


def php_case(fixed_versions, installed="8.4.21"):
    intel = {
        "observed_at": NOW.isoformat(),
        "advisories": [
            {
                "id": "CVE-2026-100001",
                "product": "php",
                "fixed_versions": fixed_versions,
                "published_at": PHP_STAMP,
                "references": ["https://www.php.net/releases/8_4_27.php"],
            }
        ],
    }
    inventory = {
        "assets": [
            {
                "asset_id": "php-app",
                "product": "php",
                "version": installed,
                "image_digest": "sha256:" + "a" * 64,
                "observed_at": NOW.isoformat(),
            }
        ]
    }
    return build_report(intel, inventory, NOW)["cases"][0]


def test_php_same_branch_fix():
    case = php_case(["8.4.27", "8.3.36"])
    assert case["fix_availability"] == "same_branch"
    assert case["fixed"] == "8.4.27"
    assert case["fixed_versions"] == ["8.4.27", "8.3.36"]
    assert case["published_at"] == PHP_STAMP


def test_php_fixed_only_on_another_branch():
    case = php_case(["8.5.13", "8.3.36"])
    assert case["status"] == "needs_evidence"
    assert case["fixed"] is None
    assert case["fix_availability"] == "other_branch_only"
    assert case["fixed_versions"] == ["8.5.13", "8.3.36"]
    assert case["published_at"] == PHP_STAMP


def test_php_unreleased_fix():
    case = php_case([])
    assert case["status"] == "needs_evidence"
    assert case["fixed"] is None
    assert case["fix_availability"] == "unreleased"
    assert case["fixed_versions"] == []


REAL_PAGE = Path(__file__).parent / "fixtures" / "nginx_security_advisories_2026-12-17.html"


async def _fetch(html):
    import httpx

    def handle(request):
        return httpx.Response(200, text=html)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handle)) as client:
        return await fetch_nginx(client)


@pytest.mark.asyncio
async def test_real_page_without_severity_labels_raises_no_gap():
    """nginx.org lists no severity at all: unknown stays unknown, but no permanent gap."""
    html = REAL_PAGE.read_text(encoding="utf-8")
    assert "severity" not in html.lower()
    feed = await _fetch(html)
    assert len(feed["advisories"]) > 20
    assert {a["severity"] for a in feed["advisories"]} == {"unknown"}
    assert not [g for g in feed["gaps"] if g["reason"] == "nginx_severity_unparsed"]
    # Detection is untouched: advisories still carry floors/ranges for the exposure judgement.
    assert all(a["fixed_versions"] and a["vulnerable_ranges"] for a in feed["advisories"])


@pytest.mark.asyncio
async def test_real_page_with_a_severity_label_still_gaps_on_unreadable_entries():
    html = REAL_PAGE.read_text(encoding="utf-8").replace(
        "<br>Not vulnerable:", "<br>Severity: <b>important</b><br>Not vulnerable:", 1
    )
    feed = await _fetch(html)
    gaps = [g for g in feed["gaps"] if g["reason"] == "nginx_severity_unparsed"]
    assert gaps and gaps[0]["advisory_ids"]
