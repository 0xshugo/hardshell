"""Distro-packaged (Debian/Ubuntu apt) nginx: judged from trivy-image, not upstream floors."""

import json
import subprocess
from datetime import timedelta

import pytest

from hardshell.early_warning import (
    build_report,
    collect_inventory,
    distro_package_version,
    image_scan_evidence,
    update_advisory_first_seen,
)
from tests.test_early_warning import NOW, nginx_intel

POSTIZ = "sha256:" + "3" * 64
OFFICIAL = "sha256:" + "5" * 64
OTHER = "sha256:" + "6" * 64
CVE = "CVE-2026-123007"
SCANNED_AT = (NOW - timedelta(days=1)).isoformat()
SEEN_LONG_AGO = {CVE: (NOW - timedelta(days=10)).isoformat()}
POSTIZ_HISTORY = (
    'CMD ["sh" "-c" "nginx && pnpm run pm2"]\n'
    "RUN |1 NEXT_PUBLIC_VERSION=v2.25.3 /bin/sh -c apt-get update && apt-get install -y "
    "--no-install-recommends     g++     make     python3-pip     bash     nginx "
    "&& rm -rf /var/lib/apt/lists/* # buildkit\n"
    "# debian.sh --arch 'amd64' out/ 'bookworm' '@1792531975'\n"
)


def postiz_asset(packaging="embedded_distro", **extra):
    return {
        "asset_id": "postiz",
        "product": "nginx",
        "version": "1.22.1",
        "image_digest": POSTIZ,
        "image_ref": "ghcr.io/gitroomhq/postiz-app:v2.25.3",
        "packaging": packaging,
        "packaging_evidence": "image_history_apt_install",
        "exposure": "local",
        "exposure_context": {
            "summary": "local_bind_behind_tunnel",
            "published": ["127.0.0.1:8093->5000/tcp"],
            "tunnel": "cloudflared",
        },
        "observed_at": NOW.isoformat(),
        **extra,
    }


def official_asset():
    return {
        "asset_id": "umwelt-frontend",
        "product": "nginx",
        "version": "1.29.3",
        "image_digest": OFFICIAL,
        "image_ref": "umwelt-mvp-frontend:nginx2root",
        "packaging": "official_image",
        "packaging_evidence": "image_env_nginx_version",
        "exposure": "local",
        "observed_at": NOW.isoformat(),
    }


def trivy_finding(
    image_id, cve, package="nginx", installed="1.22.1-9+deb12u10", fixed=None, target_type="debian"
):
    return {
        "id": cve,
        "scanner": "trivy-image",
        "severity": "medium",
        "title": cve,
        "affected": f"{package} (some/image:tag)",
        "current_version": installed,
        "fixed_version": fixed,
        "metadata": {
            "image_ref": "some/image:tag",
            "image_id": image_id,
            "containers": ["c"],
            "target": "image (debian 12.12)",
            "target_type": target_type,
        },
    }


def weekly(findings, scanned=(POSTIZ,), status="ok"):
    return {
        "timestamp": SCANNED_AT,
        "scanner_status": {"trivy": "ok", "trivy-image": status},
        "scanner_evidence": {"trivy-image": {"scanned_image_ids": list(scanned)}},
        "findings": findings,
    }


def report(assets, image_scan=None, first_seen=None):
    return build_report(
        nginx_intel(),
        {"assets": assets, "gaps": []},
        NOW,
        image_scan=image_scan,
        advisory_first_seen=first_seen,
    )


@pytest.mark.parametrize(
    ("value", "upstream", "expected"),
    [
        ("1.22.1-9+deb12u10", "1.22.1", "1.22.1-9+deb12u10"),
        ("1.18.0-6ubuntu14.4", "1.18.0", "1.18.0-6ubuntu14.4"),
        ("1.22.1-9", None, "1.22.1-9"),
        ("1.31.9-1~bookworm", "1.31.9", None),  # nginx.org package = upstream build
        ("1.22.1-9+deb12u10", "1.24.0", None),  # different nginx than the one running
        ("1.22.1", "1.22.1", None),
        (None, None, None),
    ],
)
def test_distro_package_version(value, upstream, expected):
    assert distro_package_version(value, upstream) == expected


def test_trivy_image_absence_clears_debian_backport():
    """Debian-version embedded nginx + trivy-image data without the CVE -> not_affected."""
    unrelated = trivy_finding(POSTIZ, "CVE-2009-3555")  # only an old no-dsa CVE listed
    scan = image_scan_evidence(weekly([unrelated]), source="weekly-2026-10-21.json")
    result = report([postiz_asset()], scan, SEEN_LONG_AGO)
    (case,) = result["cases"]
    assert case["status"] == "not_affected"
    assert case["reason"] == "distro_backport_fixed"
    assert case["priority"] == "P3"
    assert case["packaging"] == "embedded_distro"
    assert case["distro_package_version"] == "1.22.1-9+deb12u10"
    assert case["distro_evidence"]["image_scan"] == "weekly-2026-10-21.json"
    assert case["running_version"] == "1.22.1"
    assert case["executable"] is False
    # Cleared cases stay listed but no longer make the report need review.
    assert result["status"] == "insufficient_evidence"
    (runtime,) = result["observed_runtimes"]
    assert runtime["distro_package_version"] == "1.22.1-9+deb12u10"
    assert result["distro_evidence_source"]["report"] == "weekly-2026-10-21.json"


def test_no_trivy_data_is_lower_priority_needs_evidence():
    (case,) = report([postiz_asset()])["cases"]
    assert case["status"] == "needs_evidence"
    assert case["reason"].startswith("distro_backport_unverified")
    assert "local_bind_reachable_via_tunnel" in case["reason"]
    assert case["priority"] == "P3"
    assert case["distro_evidence"] == {"image_scan": "image_not_scanned"}
    assert case["next_steps"][0] == "check_distro_security_tracker"


def test_image_missing_from_trivy_scan_is_not_cleared():
    scan = image_scan_evidence(weekly([trivy_finding(OTHER, "CVE-2009-3555")], scanned=[OTHER]))
    (case,) = report([postiz_asset()], scan, SEEN_LONG_AGO)["cases"]
    assert case["status"] == "needs_evidence"
    assert case["reason"].startswith("distro_backport_unverified")


def test_failed_trivy_image_run_is_not_evidence():
    assert image_scan_evidence(weekly([], status="failed")) is None
    assert image_scan_evidence({"scanner_status": {"trivy": "ok"}}) is None


def test_advisory_newer_than_trivy_db_is_not_cleared():
    scan = image_scan_evidence(weekly([trivy_finding(POSTIZ, "CVE-2009-3555")]))
    fresh_seen = {CVE: (NOW - timedelta(days=2)).isoformat()}  # after scan minus DB lag
    for first_seen in (fresh_seen, None):
        (case,) = report([postiz_asset()], scan, first_seen)["cases"]
        assert case["status"] == "needs_evidence"
        assert case["distro_evidence"]["note"] == "advisory_newer_than_image_scan"


@pytest.mark.parametrize("fixed", [None, "1.22.1-9+deb12u11"])
def test_trivy_unfixed_cve_stays_affected(fixed):
    scan = image_scan_evidence(weekly([trivy_finding(POSTIZ, CVE, fixed=fixed)]))
    (case,) = report([postiz_asset()], scan, SEEN_LONG_AGO)["cases"]
    assert case["status"] == "potentially_affected"
    assert case["priority"] == "P1"
    assert case["reason"].startswith("distro_package_unfixed")
    assert case["distro_evidence"]["trivy_image"] == [
        {"package": "nginx", "installed": "1.22.1-9+deb12u10", "fixed": fixed}
    ]


def test_public_actionable_distro_case_is_not_demoted_without_evidence():
    asset = postiz_asset(exposure="public", exposure_context={"summary": "public_listener"})
    (case,) = report([asset])["cases"]
    assert case["status"] == "actionable"
    assert case["reason"].startswith("distro_backport_unverified")


def test_official_nginx_image_is_unchanged():
    # Even if trivy-image lists nginx.org's .deb for it and omits the CVE.
    scan = image_scan_evidence(
        weekly(
            [trivy_finding(OFFICIAL, "CVE-2009-3555", installed="1.29.3-1~bookworm")],
            scanned=[OFFICIAL],
        )
    )
    baseline = report([official_asset()])["cases"]
    (case,) = report([official_asset()], scan, SEEN_LONG_AGO)["cases"]
    assert case == baseline[0]
    assert case["status"] == "potentially_affected"
    assert case["packaging"] == "official_image"
    assert "distro_evidence" not in case


def test_trivy_dpkg_version_upgrades_unknown_embedded_nginx():
    scan = image_scan_evidence(
        weekly([trivy_finding(POSTIZ, "CVE-2009-3555", package="nginx-common")])
    )
    (case,) = report([postiz_asset(packaging="embedded")], scan, SEEN_LONG_AGO)["cases"]
    assert case["packaging"] == "embedded_distro"
    assert case["packaging_evidence"] == "trivy_image_dpkg_version"
    assert case["status"] == "not_affected"


def test_non_distro_findings_do_not_count():
    # A node_modules "nginx" match or an alpine package is not Debian/Ubuntu evidence.
    scan = image_scan_evidence(
        weekly(
            [
                trivy_finding(POSTIZ, CVE, target_type="node-pkg"),
                trivy_finding(POSTIZ, "CVE-2009-3555", target_type="alpine"),
            ]
        )
    )
    assert scan["packages"] == {}
    assert scan["findings"] == {}
    assert POSTIZ in scan["scanned_image_ids"]


def test_first_seen_ledger_keeps_old_stamps_and_prunes():
    advisories = nginx_intel()["advisories"]
    ledger = update_advisory_first_seen(
        {CVE: "2026-01-01T00:00:00+00:00", "CVE-OLD": "x"}, advisories, NOW
    )
    assert ledger == {CVE: "2026-01-01T00:00:00+00:00"}
    assert update_advisory_first_seen(None, advisories, NOW) == {CVE: NOW.isoformat()}


def _fake_docker(monkeypatch, containers):
    """containers: name -> (image_ref, image_id, env list, history text, nginx -v)."""

    def fake_check_output(cmd, **_kw):
        if cmd[:2] == ["docker", "ps"]:
            return "".join(f"{n}\t{c[0]}\t\n" for n, c in containers.items())
        by_id = {c[1]: c for c in containers.values()}
        if cmd[:3] == ["docker", "image", "history"]:
            return by_id[cmd[-1]][3]
        if cmd[:3] == ["docker", "image", "inspect"] and "{{json .Config.Env}}" in cmd:
            return json.dumps(by_id[cmd[-1]][2]) + "\n"
        if cmd[:3] == ["docker", "image", "inspect"]:
            return "{}\n"  # PHP gating
        if cmd[:2] == ["docker", "inspect"]:
            fmt, name = cmd[cmd.index("--format") + 1], cmd[-1]
            if "Config.Image" in fmt:
                return containers[name][0] + "\n"
            if "Config.Labels" in fmt or "NetworkSettings" in fmt:
                return "{}\n"
            return containers[name][1] + "\n"
        raise AssertionError(cmd)

    def fake_run(cmd, **_kw):
        assert cmd[:2] == ["docker", "exec"] and cmd[3] == "nginx", cmd
        version = containers[cmd[2]][4]
        return subprocess.CompletedProcess(cmd, 0, "", f"nginx version: nginx/{version}\n")

    monkeypatch.setattr(subprocess, "check_output", fake_check_output)
    monkeypatch.setattr(subprocess, "run", fake_run)


def test_collect_labels_packaging_from_image_metadata(monkeypatch):
    official_history = (
        'RUN /bin/sh -c set -x && nginxPackages=" nginx=${NGINX_VERSION}-${PKG_RELEASE}" '
        "&& apt-get install --no-install-recommends -y $nginxPackages gettext-base curl\n"
    )
    _fake_docker(
        monkeypatch,
        {
            "postiz": (
                "ghcr.io/gitroomhq/postiz-app:v2.25.3",
                POSTIZ,
                ["NODE_VERSION=22.23.4"],
                POSTIZ_HISTORY,
                "1.22.1",
            ),
            # Derived from nginx:* -> official, by Env evidence (not by "nginx" in the tag).
            "umwelt": (
                "umwelt-mvp-frontend:nginx2root",
                OFFICIAL,
                ["NGINX_VERSION=1.31.9"],
                official_history,
                "1.31.9",
            ),
            # Name says nginx, but nginx comes from apt: distro package, not upstream.
            "edge": (
                "acme/nginx-proxy:3",
                OTHER,
                None,
                "RUN apt install -y nginx-light certbot\n",
                "1.18.0",
            ),
        },
    )
    inv = collect_inventory(budget_seconds=10.0, max_workers=1)
    got = {a["asset_id"]: (a["packaging"], a["packaging_evidence"]) for a in inv["assets"]}
    assert got == {
        "postiz": ("embedded_distro", "image_history_apt_install"),
        "umwelt": ("official_image", "image_env_nginx_version"),
        "edge": ("embedded_distro", "image_history_apt_install"),
    }


def test_watch_reads_newest_weekly_report_and_persists_first_seen(tmp_path):
    from hardshell.cli import _advisory_first_seen, _latest_image_scan

    reports = tmp_path / "reports"
    reports.mkdir()
    assert _latest_image_scan(reports) is None
    old = weekly([trivy_finding(POSTIZ, CVE)])
    new = weekly([trivy_finding(POSTIZ, "CVE-2009-3555")])
    (reports / "weekly-2026-10-14.json").write_text(json.dumps(old))
    (reports / "weekly-2026-10-21.json").write_text(json.dumps(new))
    (reports / "daily-2026-10-22.json").write_text("{}")
    scan = _latest_image_scan(reports)
    assert scan["source"] == "weekly-2026-10-21.json"
    assert list(scan["findings"][POSTIZ]) == ["CVE-2009-3555"]
    (reports / "weekly-2026-10-28.json").write_text("not json")
    assert _latest_image_scan(reports) is None  # unreadable newest: no evidence, not stale

    ledger_path = tmp_path / "state" / "first-seen.json"
    advisories = nginx_intel()["advisories"]
    first = _advisory_first_seen(ledger_path, advisories, NOW - timedelta(days=10))
    again = _advisory_first_seen(ledger_path, advisories, NOW)
    assert first == again == {CVE: (NOW - timedelta(days=10)).isoformat()}
