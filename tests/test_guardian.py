"""Guardian client: what is sent, what is stored, and every failure, against a fake server."""

from __future__ import annotations

import ast
import functools
import hashlib
import itertools
import json
import logging
import os
import re
import socket
import subprocess
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import AsyncMock, patch

import httpx
import pytest
import typer
from typer.testing import CliRunner

from hardshell import guardian
from hardshell.cli import app
from hardshell.models import ALLOWLISTED_COUNTS
from hardshell.scanners import SCANNER_CLASSES

ROOT = Path(__file__).resolve().parents[1]
KEY = "HS-SOLO-ABCD-EFGH-JKLM-NPQR"
OTHER_KEY = "HS-SOLO-WXYZ-WXYZ-WXYZ-WXYZ"
MARK = "ZZmarkerZZ"
START = 1_900_000_000
DAY = 86400
COMPLETE = {"coverage": "complete"}


class FakeTransport(httpx.BaseTransport):
    """Answers as an unread stream, like a real connection."""

    def __init__(self, server):
        self.server = server

    def handle_request(self, request):
        request.read()
        answer = self.server(request)
        return httpx.Response(
            answer.status_code, headers=answer.headers, stream=httpx.ByteStream(answer.content)
        )


class FakeServer:
    """The server's side of the contract, with the same clock as the client."""

    def __init__(self):
        self.now = START
        self.keys = {KEY: "a"}  # the valid licence keys and the contract of each
        self.requests: list[httpx.Request] = []
        self.answers: list = []  # queued answers replace the normal behaviour
        self.cancelled = False
        self.machines: set[str] = set()
        self.slugs = {"taken-name": "other-machine"}
        self.beats: dict[str, dict] = {}
        self.unpublished: set[str] = set()
        self.cached_pages = 0  # so many more page requests get the old, published answer
        self.old = False  # a server from before unpublish existed
        self.issued = 0

    def who(self, body):
        """The registration meant, or None: every contract has its own machine names."""
        contract = self.keys.get(body["license_key"])
        node = body["node_id"]
        return contract and (node if contract == "a" else f"{node}/{contract}")

    def bodies(self, path=None):
        return [json.loads(r.content) for r in self.requests if path in (None, r.url.path)]

    def __call__(self, request):
        self.requests.append(request)
        if self.answers:
            answer = self.answers.pop(0)
            if isinstance(answer, Exception):
                raise answer
            return answer
        path = request.url.path
        if request.method == "GET":
            assert request.content == b"" and not request.url.query
            return self._page(path.removeprefix("/trust/").removesuffix(".json"))
        body = json.loads(request.content)
        if path == guardian.HEARTBEAT_PATH:
            return self._heartbeat(body)
        if path in (guardian.UNPUBLISH_PATH, guardian.DEACTIVATE_PATH):
            return self._stop(path, body)  # also with a cancelled licence
        if self.cancelled:
            return httpx.Response(403, json={"error": "license_expired"})
        node = self.who(body)
        if node is None:
            return httpx.Response(403, json={"error": "invalid_license_key"})
        if path == guardian.PUBLISH_PATH:
            return self._publish(node, body)
        if path == guardian.ACTIVATE_PATH:
            self.machines.add(node)
        elif node not in self.machines:
            return httpx.Response(403, json={"error": "node_not_activated"})
        self.issued += 1
        token = f"token.{self.issued:04d}.{node}.{self.now + 14 * DAY}"
        return httpx.Response(
            200,
            json={
                "token": token,
                "refresh_after": self.now + 7 * DAY,
                "expires_at": self.now + 14 * DAY,
            },
        )

    def _heartbeat(self, body):
        _, _, node, expires = body["entitlement_token"].split(".")
        if self.now >= int(expires):
            return httpx.Response(403, json={"error": "entitlement_expired_token"})
        if node not in self.machines:
            return httpx.Response(403, json={"error": "node_not_activated"})
        reserved = self.beats.get(node, {}).get("slug")
        slug = reserved  # only publish changes a name that is there
        if slug is None and node not in self.unpublished:
            slug = body.get("public_slug")
        if slug and self.slugs.setdefault(slug, node) != node:
            return httpx.Response(409, json={"error": "slug_already_claimed"})
        self.beats[node] = {
            "slug": slug,
            "late_after": self.now + body["interval_seconds"] * 2 + 60,
            "summary": body["posture_summary"],
        }
        if self.old:
            return httpx.Response(200, json={"status": "alive", "public_slug": slug})
        page = "unpublished" if node in self.unpublished else "published" if slug else "none"
        shown = slug if page == "published" else None
        return httpx.Response(200, json={"status": "alive", "public_slug": shown, "page": page})

    def _stop(self, path, body):
        node = self.who(body)
        if node is None:
            return httpx.Response(403, json={"error": "invalid_license_key"})
        if self.old and path == guardian.UNPUBLISH_PATH:
            return httpx.Response(404, json={"error": "not_found"})
        removed = f"removed {node}"
        if node not in self.machines and removed not in self.machines:
            return httpx.Response(404, json={"error": "node_not_activated"})
        if path == guardian.UNPUBLISH_PATH:
            changed = node not in self.unpublished
            self.unpublished.add(node)
            slug = self.beats.get(node, {}).get("slug")
            answer = {"status": "unpublished", "changed": changed, "reserved_slug": slug}
            return httpx.Response(200, json={**answer, "node_id": body["node_id"]})
        changed = node in self.machines
        answer = {"status": "deactivated", "changed": changed, "node_id": body["node_id"]}
        self.machines = self.machines - {node} | {removed}
        if not self.old:
            self.unpublished.add(node)
            answer["page"] = "unpublished"
        return httpx.Response(200, json=answer)

    def _publish(self, node, body):
        if node not in self.machines:
            return httpx.Response(404, json={"error": "node_not_activated"})
        beat = self.beats.get(node, {"slug": None})
        slug = body.get("public_slug") or beat["slug"]
        if slug and self.slugs.setdefault(slug, node) != node:
            return httpx.Response(409, json={"error": "slug_already_claimed"})
        self.unpublished.discard(node)
        if slug is None or node not in self.beats:
            answer = {"status": "waiting_for_heartbeat", "public_slug": None}
        else:
            beat["slug"] = slug
            answer = {"status": "published", "public_slug": slug}
        return httpx.Response(200, json={**answer, "node_id": body["node_id"], "changed": True})

    def _page(self, slug):
        if self.cached_pages > 0:
            self.cached_pages -= 1
        elif self.page(slug) is None:
            return httpx.Response(404, json={"error": "not_found"})
        return httpx.Response(200, text="<html>")

    def page(self, slug):
        for node, beat in self.beats.items():
            if beat["slug"] == slug and node not in self.unpublished:
                return "stale" if self.now > beat["late_after"] else "alive"
        return None


def stamp(epoch):
    return datetime.fromtimestamp(epoch, UTC).isoformat()


def clean_scan(now=START):
    return {
        "timestamp": stamp(now),
        "hostname": "h",
        "findings": [],
        "status": "complete",
        "scanner_status": {"system": "ok", "trivy": "ok"},
        "scanner_evidence": {"system": COMPLETE, "trivy": COMPLETE},
        "kev_checked": True,
        "allowlisted": dict.fromkeys(ALLOWLISTED_COUNTS, 0),
    }


def clean_warning(now=START):
    return {
        "generated_at": stamp(now),
        "status": "insufficient_evidence",
        "feed_gaps": [],
        "coverage_gaps": [],
        "cases": [],
        "observed_runtimes": [{"product": "nginx"}],
    }


@pytest.fixture(autouse=True)
def built_once(monkeypatch):
    """Building the command line takes most of the time of a call, and it is always the same."""
    monkeypatch.setattr("typer.testing._get_command", _command_line, raising=False)


_command_line = functools.cache(typer.main.get_command)


class Machine:
    def __init__(self, tmp_path, server):
        self.server = server
        self.state = tmp_path / "state"
        self.state.mkdir(mode=0o700)
        self.home = tmp_path / "home"
        self.home.mkdir()
        self.scan = tmp_path / "scan.json"
        self.warning = tmp_path / "warning.json"
        self.key_file = tmp_path / "licence"
        self.key_file.write_text(KEY + "\n")
        self.key_file.chmod(0o600)
        self.report()

    def report(self, scan=None, warning=None):
        self.scan.write_text(json.dumps(scan or clean_scan(self.server.now)))
        self.warning.write_text(json.dumps(warning or clean_warning(self.server.now)))

    def run(self, *args, stdin=None):
        return CliRunner().invoke(app, ["guardian", *map(str, args)], input=stdin)

    def activate(self, node="web-01", *extra):
        return self.run("activate", "--node-id", node, "--key-file", self.key_file, *extra)

    def local_only(self):
        return self.run("deactivate", "--local-only", "--page-may-be-public")

    def send(self, *extra):
        return self.run("send", "--scan", self.scan, "--early-warning", self.warning, *extra)

    def saved(self):
        return json.loads((self.state / "state.json").read_text())


@pytest.fixture
def server(monkeypatch):
    fake = FakeServer()
    monkeypatch.setattr(guardian, "_transport", FakeTransport(fake))
    monkeypatch.setattr(guardian, "_now", lambda: fake.now)
    monkeypatch.setattr(guardian, "PAGE_CACHE_SECONDS", 0)
    return fake


@pytest.fixture
def machine(tmp_path, server, monkeypatch):
    made = Machine(tmp_path, server)
    monkeypatch.setattr(guardian, "STATE_DIR", made.state)
    monkeypatch.setenv("HARDSHELL_HOME", str(made.home))
    return made


@pytest.fixture
def registered(machine):
    result = machine.activate()
    assert result.exit_code == 0, result.output
    machine.server.requests.clear()
    return machine


# ── What is sent ─────────────────────────────────────────────────────────────


def marked(value):
    """Copy a report with the marker in every string and every free key."""
    if isinstance(value, str):
        return f"{MARK}{value}"
    if isinstance(value, list):
        return [marked(item) for item in value]
    if isinstance(value, dict):
        return {key: marked(item) for key, item in value.items()} | {f"{MARK}key": MARK}
    return value


def full_reports():
    """Reports with every field the real models have."""
    from hardshell.models import Finding, ScanResult, ScanSummary

    finding = Finding(
        id="CVE-1",
        scanner="trivy",
        severity="high",
        title="t",
        description="d",
        affected="a",
        current_version="1",
        fixed_version="2",
        remediation="r",
        location="l",
        metadata={"image": "i", "nested": {"names": ["n"]}},
        in_cisa_kev=True,
    )
    result = ScanResult(
        timestamp=datetime.fromtimestamp(START, UTC),
        hostname="h",
        os_info="o",
        scanners_used=["trivy"],
        findings=[finding],
        summary=ScanSummary.from_findings([finding]),
        status="complete",
        scanner_status={"trivy": "failed"},
        scanner_evidence={"trivy": {"detail": "x"}},
        kev_checked=True,
        allowlisted=dict.fromkeys(ALLOWLISTED_COUNTS, 1),
    )
    warning = clean_warning() | {
        "scope": "s",
        "feed_gaps": [{"source": "u", "reason": "inventory_failed", "error": "e"}],
        "coverage_gaps": [{"asset": "a", "reason": "image_changed"}],
        "cases": [{"case_id": "c", "status": "actionable", "asset": {"name": "n"}}],
        "observed_runtimes": [{"product": "php", "container": "c", "version": "8"}],
    }
    return json.loads(result.model_dump_json()), warning


def test_marker_in_every_field_never_leaves_the_machine(registered, caplog):
    caplog.set_level(logging.DEBUG)
    scan, warning = full_reports()
    scan, warning = marked(scan), marked(warning)
    scan["timestamp"], warning["generated_at"] = stamp(START), stamp(START)
    registered.report(scan, warning)
    receipts = registered.home / "build" / "remediation"
    receipts.mkdir(parents=True)
    raw = json.dumps({"product": MARK, "note": MARK}).encode()
    (receipts / f"{MARK}.json").write_bytes(raw)

    shown = registered.send("--dry-run")
    sent = registered.send()
    status = registered.run("status")

    assert (shown.exit_code, sent.exit_code, status.exit_code) == (0, 0, 0)
    [request] = registered.server.requests
    outside = [shown.output, sent.output, status.output, caplog.text, str(request.url)]
    outside += [request.content.decode(), str(request.headers), registered.saved()]
    assert MARK.lower() not in repr(outside).lower()
    payload = json.loads(request.content)["posture_summary"]["payload"]
    assert payload["scan"]["status"] == "unverified"
    assert payload["scan"]["counts"] == dict.fromkeys(guardian.SEVERITIES, 1) | {"other": 2}
    assert payload["scan"]["failed_scanners"] == ["other", "trivy"]
    assert payload["early_warning"] == {
        "actionable": None,
        "coverage_gaps_total": 2,
        "coverage_gaps_by_reason": {"other": 2},
        "observed_products": ["other"],
    }
    digest = hashlib.sha256(raw).hexdigest()
    assert payload["remediation_receipts"] == {"count": 1, "digests": [{"receipt_sha256": digest}]}


@pytest.mark.parametrize("report", ["scan", "warning"])
def test_marker_in_one_field_at_a_time_never_appears(registered, caplog, report):
    """Also the time, status and list fields, where a bad value stops the send."""
    caplog.set_level(logging.DEBUG)
    originals = dict(zip(("scan", "warning"), full_reports(), strict=True))
    codes = set()
    for field in originals[report]:
        for value in (MARK, [MARK], {MARK: MARK}, [{MARK: MARK, "status": [MARK]}]):
            changed = originals | {report: originals[report] | {field: value}}
            registered.report(changed["scan"], changed["warning"])
            for extra in ([], ["--dry-run"]):
                result = registered.send(*extra)
                codes.add(result.exit_code)
                assert MARK not in result.output, field
                assert "unexpected failure" not in result.output, field
    sent = b"".join(r.content for r in registered.server.requests).decode()
    assert MARK not in sent + caplog.text
    assert codes == {0, 3}


def test_payload_has_only_the_documented_fields(registered):
    scan, warning = full_reports()
    registered.report(scan, warning)
    assert registered.send("--slug", "my-server").exit_code == 0
    [body] = registered.server.bodies()
    assert set(body) == {
        "entitlement_token",
        "interval_seconds",
        "posture_summary",
        "public_slug",
    }
    assert body["interval_seconds"] == 1800
    payload = body["posture_summary"]["payload"]
    assert payload == {
        "schema_version": 1,
        "purpose": "hardshell.posture_summary.v1",
        "overall_status": "attention_required",
        "scan": {
            "scanned_at": "2030-03-17T17:46:40Z",
            "status": "partial",
            # One finding is in the report; the allowlist took out one more of each kind.
            "counts": {"critical": 1, "high": 2, "medium": 1, "low": 1, "info": 1, "other": 1},
            "kev_checked": False,
            "kev_open": 2,
            "completed_scanners": [],
            "failed_scanners": ["trivy"],
        },
        "early_warning": {
            "actionable": 1,
            "coverage_gaps_total": 2,
            "coverage_gaps_by_reason": {"image_changed": 1, "inventory_failed": 1},
            "observed_products": ["php"],
        },
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    digest = hashlib.sha256(canonical.encode()).hexdigest()
    assert body["posture_summary"]["content_sha256"] == digest


def test_dry_run_shows_exactly_what_is_sent_and_uses_no_network(registered):
    shown = json.loads(registered.send("--dry-run", "--slug", "my-server").stdout)
    assert registered.server.requests == []
    assert not (registered.saved())["slug"]
    registered.send("--slug", "my-server")
    [body] = registered.server.bodies()
    assert shown["destination"] == "https://hardshell.aoifuture.com"
    assert shown["send"]["body"] == body | {"entitlement_token": "(not shown)"}
    assert shown["renew_registration_when_due"]["body"] == {
        "license_key": "(not shown)",
        "node_id": "web-01",
    }


def test_dry_run_works_before_registration(machine):
    result = machine.send("--dry-run")
    assert result.exit_code == 0
    assert json.loads(result.stdout)["send"]["body"]["posture_summary"]["payload"]
    assert "not registered" in result.stderr
    assert machine.server.requests == []


@pytest.mark.parametrize(
    ("scan", "warning", "expected"),
    [
        ({}, {}, "verified"),
        ({"findings": [{"severity": "high"}]}, {}, "verified"),
        ({"findings": [{"severity": "critical"}]}, {}, "attention_required"),
        ({"findings": [{"severity": "low", "in_cisa_kev": True}]}, {}, "attention_required"),
        ({}, {"cases": [{"status": "actionable"}]}, "attention_required"),
        ({}, {"cases": [{"status": "needs_evidence"}]}, "partial_verified"),
        ({}, {"cases": [{"status": "not_affected"}]}, "verified"),
        ({"findings": [{"severity": "new-word"}]}, {}, "partial_verified"),
        ({"status": "partial"}, {}, "partial_verified"),
        ({"scanner_status": {}}, {}, "partial_verified"),
        ({"kev_checked": False}, {}, "partial_verified"),
        ({"scanner_status": {"trivy": "failed"}}, {}, "partial_verified"),
        ({}, {"feed_gaps": [{"reason": "acquisition_failed"}]}, "partial_verified"),
        ({}, {"coverage_gaps": [{"reason": "image_changed"}]}, "partial_verified"),
    ],
)
def test_overall_status_never_hides_missing_evidence(registered, scan, warning, expected):
    registered.report(clean_scan() | scan, clean_warning() | warning)
    assert registered.send().exit_code == 0
    [body] = registered.server.bodies()
    assert body["posture_summary"]["payload"]["overall_status"] == expected


def test_early_warning_without_inventory_is_sent_as_a_gap(registered):
    warning = clean_warning() | {"feed_gaps": [{"reason": "inventory_failed"}]}
    del warning["coverage_gaps"], warning["observed_runtimes"]
    registered.report(None, warning)
    assert registered.send().exit_code == 0
    [body] = registered.server.bodies()
    section = body["posture_summary"]["payload"]["early_warning"]
    assert section == {
        "actionable": None,
        "coverage_gaps_total": 1,
        "coverage_gaps_by_reason": {"inventory_failed": 1},
        "observed_products": [],
    }


def sent_payload(machine, scan=None, warning=None):
    machine.server.requests.clear()
    machine.report(clean_scan() | (scan or {}), clean_warning() | (warning or {}))
    assert machine.send().exit_code == 0
    [body] = machine.server.bodies()
    return body["posture_summary"]["payload"]


def test_the_proof_that_php_is_absent_stays_in_the_local_report(registered):
    before = sent_payload(registered)["early_warning"]
    after = sent_payload(registered, None, {"php_confirmed_absent": True})["early_warning"]
    assert after == before


def test_a_clean_and_matched_scan_sends_real_zeros(registered):
    payload = sent_payload(registered)
    assert payload["scan"]["status"] == "complete"
    assert payload["scan"]["counts"] == dict.fromkeys(guardian.SEVERITIES, 0)
    assert (payload["scan"]["kev_checked"], payload["scan"]["kev_open"]) == (True, 0)
    assert payload["early_warning"]["actionable"] == 0
    assert payload["early_warning"]["coverage_gaps_total"] == 0


def scan_for_real(
    machine, *args, installed=("system",), findings=(), exit_code=0, evidence=COMPLETE
):
    """Run `hardshell scan` with fake scanners and leave its report for `send`."""

    def scanner(name):
        found = [f for f in findings if f.scanner == name]
        fields = {"name": name, "scan": AsyncMock(return_value=found), "evidence": evidence}
        return type("Fake", (), fields)()

    machine.server.now = int(time.time())
    machine.report()
    with (
        patch("hardshell.scanners.list_available_scanners", return_value=list(installed)),
        patch("hardshell.scanners.get_scanner", side_effect=scanner),
        patch("hardshell.intel.epss.enrich_epss", AsyncMock()),
    ):
        result = CliRunner().invoke(
            app, ["scan", *args, "--enrich", "--format", "json", "--output", str(machine.scan)]
        )
    assert result.exit_code == exit_code, result.output
    assert machine.activate().exit_code == 0
    machine.server.requests.clear()
    assert machine.send().exit_code == 0
    [body] = machine.server.bodies()
    return body["posture_summary"]["payload"]


def finding(name, scanner, severity="critical"):
    from hardshell.models import Finding

    return Finding(
        id=name, scanner=scanner, severity=severity, title="t", description="d", affected="a"
    )


def test_the_default_scan_is_never_sent_as_free_of_vulnerabilities(machine, monkeypatch, tmp_path):
    """Default settings end to end: only `system` runs, which finds no vulnerabilities."""
    monkeypatch.chdir(tmp_path)
    payload = scan_for_real(machine)
    assert payload["overall_status"] == "partial_verified"
    assert payload["scan"] == {
        "scanned_at": payload["scan"]["scanned_at"],
        "status": "complete",
        "counts": dict.fromkeys(guardian.SEVERITIES),
        "kev_checked": False,
        "kev_open": None,
        "completed_scanners": ["system"],
        "failed_scanners": [],
    }


def test_the_default_scan_still_sends_what_it_found(machine, monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    payload = scan_for_real(machine, findings=[finding("SSH-ROOT", "system")])
    assert payload["overall_status"] == "attention_required"
    assert payload["scan"]["counts"] == dict.fromkeys(guardian.SEVERITIES) | {"critical": 1}


def test_the_documented_scan_is_verified(machine, monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    payload = scan_for_real(
        machine, "--scanner", "system,trivy", installed=("system", "trivy", "grype")
    )
    assert payload["overall_status"] == "verified"
    assert payload["scan"]["completed_scanners"] == ["system", "trivy"]
    assert payload["scan"]["counts"] == dict.fromkeys(guardian.SEVERITIES, 0)
    assert (payload["scan"]["kev_checked"], payload["scan"]["kev_open"]) == (True, 0)


def test_a_ghsa_only_vulnerability_is_not_sent_as_matched(machine, monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    found = [finding("GHSA-aaaa-bbbb-cccc", "trivy", "low")]
    payload = scan_for_real(machine, "--scanner", "trivy", installed=("trivy",), findings=found)
    assert payload["overall_status"] == "partial_verified"
    assert (payload["scan"]["kev_checked"], payload["scan"]["kev_open"]) == (False, None)
    assert payload["scan"]["counts"]["low"] == 1


@pytest.mark.parametrize("installed", [("system",), ("system", "trivy")])
def test_scan_all_names_the_scanners_that_are_not_installed(
    machine, monkeypatch, tmp_path, installed
):
    monkeypatch.chdir(tmp_path)
    payload = scan_for_real(machine, "--scanner", "all", installed=installed, exit_code=2)
    scan = payload["scan"]
    assert (payload["overall_status"], scan["status"]) == ("partial_verified", "partial")
    assert scan["completed_scanners"] == list(installed)
    assert set(scan["failed_scanners"]) == guardian.SCANNERS - set(installed)
    assert scan["counts"] == dict.fromkeys(guardian.SEVERITIES)


@pytest.mark.parametrize(
    "status, evidence, completed, failed, word",
    [
        ({"trivy": "ok"}, {"trivy": COMPLETE}, ["trivy"], [], "complete"),
        ({"grype": "ok"}, {"grype": COMPLETE}, ["grype"], [], "complete"),
        ({"trivy": "ok"}, {}, [], ["trivy"], "partial"),
        # Containers only: finished, but it says nothing about the packages of the host.
        ({"trivy-image": "ok"}, {"trivy-image": COMPLETE}, ["trivy-image"], [], "complete"),
        ({"trivy-image": "ok"}, {"trivy-image": {"coverage": "none"}}, [], [], "unverified"),
        (
            {"system": "ok", "trivy": "ok"},
            {"system": COMPLETE, "trivy": {"coverage": "partial"}},
            ["system"],
            ["trivy"],
            "partial",
        ),
        ({"grype": "ok", "trivy": "failed"}, {"grype": COMPLETE}, ["grype"], ["trivy"], "partial"),
        ({MARK: "ok"}, {MARK: COMPLETE}, ["other"], [], "complete"),
        ({"trivy": "ok"}, {"trivy": {"coverage": MARK}}, [], ["trivy"], "partial"),
    ],
)
def test_completed_scanners(registered, status, evidence, completed, failed, word):
    payload = sent_payload(registered, {"scanner_status": status, "scanner_evidence": evidence})
    scan = payload["scan"]
    assert (scan["completed_scanners"], scan["failed_scanners"]) == (completed, failed)
    assert scan["status"] == word
    sure = word == "complete" and completed[0] in ("trivy", "grype")
    assert scan["counts"]["critical"] == (0 if sure else None)
    assert payload["overall_status"] == ("verified" if sure else "partial_verified")


@pytest.mark.parametrize("value", [False, None, "true", 1, "missing"])
def test_exploited_count_is_unverified_without_matching(registered, value):
    """Also a report from an older version, which has no such field."""
    scan = clean_scan() | {"kev_checked": value}
    if value == "missing":
        del scan["kev_checked"]
    registered.report(scan)
    assert registered.send().exit_code == 0
    [body] = registered.server.bodies()
    section = body["posture_summary"]["payload"]["scan"]
    assert (section["kev_checked"], section["kev_open"]) == (False, None)
    assert section["counts"]["critical"] == 0  # the scan itself was complete


@pytest.mark.parametrize(
    ("change", "status"),
    [
        ({"scanner_status": {"trivy": "failed"}}, "partial"),
        ({"scanner_status": {"trivy": "ok", "lynis": "unavailable"}}, "partial"),
        ({"status": "partial"}, "partial"),
        ({"status": "done"}, "unverified"),
        ({"status": None}, "unverified"),
        ({"scanner_status": {}}, "unverified"),
    ],
)
def test_incomplete_scan_sends_no_zero_but_keeps_what_it_found(registered, change, status):
    found = {"findings": [{"severity": "high", "in_cisa_kev": True}, {"severity": "high"}]}
    for findings, high, kev in (({}, None, None), (found, 2, 1)):
        section = sent_payload(registered, change | findings)["scan"]
        assert section["status"] == status
        assert section["counts"] == dict.fromkeys(guardian.SEVERITIES) | {"high": high}
        assert section["kev_open"] == kev


@pytest.mark.parametrize(
    ("warning", "actionable", "gaps"),
    [
        ({"cases": [{"status": "actionable"}, {"status": "actionable"}]}, 2, 0),
        ({"cases": [{"status": "not_affected"}]}, 0, 0),
        ({"cases": [{"status": "needs_evidence"}]}, None, 0),
        ({"cases": [{"status": "new-word"}]}, None, 0),
        ({"feed_gaps": [{"reason": "acquisition_failed"}, {"reason": "new"}]}, None, 2),
        (
            {"cases": [{"status": "actionable"}], "coverage_gaps": [{"reason": "image_changed"}]},
            1,
            1,
        ),
    ],
)
def test_early_warning_counts(registered, warning, actionable, gaps):
    section = sent_payload(registered, None, warning)["early_warning"]
    assert (section["actionable"], section["coverage_gaps_total"]) == (actionable, gaps)
    assert sum(section["coverage_gaps_by_reason"].values()) == gaps


@pytest.mark.parametrize("fetched", [True, False])
async def test_report_of_the_real_scan_says_whether_matching_was_done(
    registered, monkeypatch, fetched
):
    import hardshell.scanners
    from hardshell.cli import _run_scan
    from hardshell.config import ScanConfig
    from hardshell.intel import epss, kev
    from hardshell.models import Finding, Severity

    class Scanner:
        name = "trivy"
        evidence = COMPLETE

        async def scan(self, _cfg):
            common = {"scanner": "trivy", "title": "t", "affected": "a"}
            return [Finding(id="CVE-2026-1111", severity=Severity.MEDIUM, **common)]

    async def catalog():
        if not fetched:
            raise httpx.ConnectError("no network")
        return {"CVE-2026-1111"}

    async def no_epss(_findings):
        return None

    monkeypatch.setattr(hardshell.scanners, "list_available_scanners", lambda: ["trivy"])
    monkeypatch.setattr(hardshell.scanners, "get_scanner", lambda _name: Scanner())
    monkeypatch.setattr(kev, "_fetch_kev_cves", catalog)
    monkeypatch.setattr(epss, "enrich_epss", no_epss)
    for enrich in (True, False):
        cfg = ScanConfig(
            scanners=["trivy"], enrich=enrich, format="json", output=str(registered.scan)
        )
        await _run_scan(cfg)
        report = json.loads(registered.scan.read_text())
        monkeypatch.setattr(guardian, "_now", lambda: int(datetime.now(UTC).timestamp()))
        section, _ = guardian._scan_section(report, guardian._now())
        done = enrich and fetched
        assert (section["kev_checked"], section["kev_open"]) == (done, 1 if done else None)
        assert section["counts"]["medium"] == 1


def test_receipts_count_all_and_send_the_last_25_digests(registered):
    receipts = registered.home / "build" / "remediation"
    receipts.mkdir(parents=True)
    for number in range(30):
        (receipts / f"{number:02d}.json").write_text(json.dumps({"n": number}))
    (receipts / "broken.json").write_text("{")
    (receipts / "note.txt").write_text("{}")
    registered.send()
    [body] = registered.server.bodies()
    section = body["posture_summary"]["payload"]["remediation_receipts"]
    assert section["count"] == 30
    assert len(section["digests"]) == 25
    assert section["digests"][-1]["receipt_sha256"] == hashlib.sha256(b'{"n": 29}').hexdigest()


def test_receipts_folder_can_be_given(registered, tmp_path):
    folder = tmp_path / MARK
    folder.mkdir()
    (folder / "one.json").write_text("{}")
    result = registered.send("--remediation-dir", folder)
    assert result.exit_code == 0 and "note" not in result.output
    [body] = registered.server.bodies()
    digest = hashlib.sha256(b"{}").hexdigest()
    expected = {"count": 1, "digests": [{"receipt_sha256": digest}]}
    assert body["posture_summary"]["payload"]["remediation_receipts"] == expected
    assert MARK not in registered.server.requests[0].content.decode() + result.output


@pytest.mark.parametrize("extra", [[], ["--dry-run"]])
def test_unreadable_receipts_folder_is_left_out_and_said(registered, tmp_path, extra):
    result = registered.send("--remediation-dir", tmp_path / MARK, *extra)
    assert result.exit_code == 0
    assert "--remediation-dir folder could not be read" in result.stderr
    assert MARK not in result.output
    assert "remediation_receipts" not in result.stdout
    assert all(b"remediation_receipts" not in r.content for r in registered.server.requests)
    # Without the option a missing default folder is normal and not worth a note.
    assert "remediation" not in registered.send(*extra).stderr


def test_vocabulary_follows_the_code():
    """A new scanner or gap reason must be added here, or it is sent as "other"."""
    assert set(SCANNER_CLASSES) == guardian.SCANNERS
    found = set()
    for path in [
        ROOT / "src/hardshell/cli.py",
        ROOT / "src/hardshell/early_warning.py",
        *(ROOT / "src/hardshell/intel").glob("*.py"),
    ]:
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, ast.Dict):
                for key, value in zip(node.keys, node.values, strict=True):
                    if isinstance(key, ast.Constant) and key.value in ("reason", "deferred_reason"):
                        found |= {
                            leaf.value
                            for leaf in ast.walk(value)
                            if isinstance(leaf, ast.Constant)
                            and isinstance(leaf.value, str)
                            and re.fullmatch(r"[a-z]+(_[a-z]+)+", leaf.value)
                        }
    assert len(found) > 10
    # Two notes of the AI review, and a field name.
    not_gaps = {"budget_store_unavailable", "provider_key_missing", "deferred_reason"}
    assert found - not_gaps <= guardian.GAP_REASONS


# ── The key and the destination ──────────────────────────────────────────────


def test_activate_sends_only_key_and_name_and_stores_private_files(machine):
    result = machine.activate()
    assert result.exit_code == 0
    [request] = machine.server.requests
    assert str(request.url) == "https://hardshell.aoifuture.com/v1/licenses/activate"
    assert json.loads(request.content) == {"license_key": KEY, "node_id": "web-01"}
    assert sorted(p.name for p in machine.state.iterdir()) == ["registration.json", "state.json"]
    assert {p.stat().st_mode & 0o777 for p in machine.state.iterdir()} == {0o600}
    token = json.loads((machine.state / "registration.json").read_text())["token"]
    assert KEY not in result.output and token not in result.output


def test_activate_reads_the_key_from_standard_input(machine):
    result = machine.run("activate", "--node-id", "web-01", "--key-file", "-", stdin=KEY + "\n")
    assert result.exit_code == 0
    assert json.loads((machine.state / "registration.json").read_text())["key"] == KEY


@pytest.mark.parametrize(
    "args",
    [
        ["--node-id", "web-01", "--key-file", KEY],
        ["--node-id", KEY, "--key-file", "-"],
        ["--node-id", "web-01", "--key-file", "-", KEY],
        ["--node-id", "web-01", "--key-file", "-", "--key", KEY],
        ["--node-id", "web-01", "--key-file", "-", f"--key={KEY}"],
    ],
)
def test_key_as_an_argument_is_refused_and_not_repeated(machine, args):
    result = machine.run("activate", *args, stdin=KEY)
    assert result.exit_code == 2
    assert KEY not in result.output
    assert machine.server.requests == []


@pytest.mark.parametrize(
    "command", [None, "activate", "send", "status", "unpublish", "publish", "deactivate"]
)
@pytest.mark.parametrize("extra", [[KEY], ["--key", KEY], [f"--key={KEY}"], [f"--{KEY}"]])
def test_a_misplaced_key_is_not_repeated_by_any_command(registered, caplog, command, extra):
    result = registered.run(*([command] if command else []), *extra)
    assert result.exit_code == 2
    assert KEY not in result.output + caplog.text + repr(result.exception)
    assert "wrong arguments (not repeated here)" in result.stderr
    assert registered.server.requests == []
    assert (registered.state / "registration.json").exists()


def test_guardian_help_still_works(machine):
    assert machine.run("--help").exit_code == 0
    # GitHub Actions gets coloured help, which splits the option name with colour codes
    shown = re.sub(r"\x1b\[[0-9;]*m", "", machine.run("activate", "--help").output)
    assert "--node-id" in shown
    for command in ("deactivate", "unpublish", "publish"):
        assert command in machine.run().output


@pytest.mark.parametrize("content", ["", "nonsense\n", KEY + "\nsecond line"])
def test_a_text_that_is_not_a_key_is_not_sent(machine, content):
    result = machine.run("activate", "--node-id", "web-01", "--key-file", "-", stdin=content)
    assert result.exit_code == 2
    assert machine.server.requests == []


def test_key_and_token_never_appear_in_output_or_logs(machine, caplog):
    caplog.set_level(logging.DEBUG)
    output = machine.activate().output
    token = json.loads((machine.state / "registration.json").read_text())["token"]
    machine.server.answers = [
        httpx.Response(403, json={"error": f"{KEY} {token}"}),
        httpx.Response(500, text=f"{KEY} {token}"),
        httpx.Response(302, headers={"Location": f"https://x.invalid/{KEY}/{token}"}),
        httpx.Response(200, text=f"{KEY} {token}"),
        httpx.ConnectError(f"{KEY} {token}"),
        RuntimeError(f"{KEY} {token}"),
    ]
    for _ in range(6):
        result = machine.send()
        assert result.exit_code in (1, 2)
        output += result.output
    output += machine.send().output + machine.send("--dry-run").output
    output += machine.run("status").output
    assert KEY not in output + caplog.text
    assert token not in output + caplog.text


@pytest.mark.parametrize(
    "url",
    [
        "http://hardshell.aoifuture.com/v1",
        "https://hardshell.aoifuture.com.evil.invalid/v1",
        "https://evil.invalid/v1",
        "https://hardshell.aoifuture.com:8443/v1",
        "https://user@hardshell.aoifuture.com/v1",
        "http://127.0.0.1:8080/v1",
    ],
)
def test_other_destinations_are_refused(registered, monkeypatch, url):
    with pytest.raises(guardian.GuardianError):
        guardian._check_destination(httpx.URL(url))
    monkeypatch.setattr(guardian, "OFFICIAL_ORIGIN", url)
    result = registered.send()
    assert result.exit_code == 2
    assert registered.server.requests == []


def test_nothing_in_the_environment_or_options_changes_the_destination(registered, monkeypatch):
    source = (ROOT / "src/hardshell/guardian.py").read_text()
    assert "os.environ" not in source and "getenv" not in source
    for name in ("HTTPS_PROXY", "ALL_PROXY", "HARDSHELL_RELAY_URL", "HARDSHELL_GUARDIAN_URL"):
        monkeypatch.setenv(name, "http://evil.invalid:1")
    assert registered.send().exit_code == 0
    assert registered.server.requests[0].url.host == "hardshell.aoifuture.com"
    for option in ("--url", "--relay", "--server", "--state-dir"):
        assert registered.send(option, "https://evil.invalid").exit_code == 2
    assert len(registered.server.requests) == 1


@pytest.mark.parametrize("code", [301, 302, 307, 308])
def test_redirects_are_not_followed(registered, code):
    registered.server.answers = [
        httpx.Response(code, headers={"Location": "https://evil.invalid/v1/witness/heartbeat"})
    ]
    result = registered.send()
    assert result.exit_code == 1
    assert "redirect" in result.output
    assert len(registered.server.requests) == 1


# ── What is stored ───────────────────────────────────────────────────────────


def test_missing_state_directory_says_how_to_create_it(machine):
    machine.state.rmdir()
    result = machine.activate()
    assert result.exit_code == 2
    assert "sudo install -d -m 0700" in result.output
    assert machine.server.requests == []


@pytest.mark.parametrize("problem", ["mode", "link", "owner"])
def test_unsafe_state_directory_stops_before_the_network(machine, monkeypatch, problem):
    if problem == "mode":
        machine.state.chmod(0o750)
    elif problem == "link":
        link = machine.state.with_name("link")
        link.symlink_to(machine.state)
        monkeypatch.setattr(guardian, "STATE_DIR", link)
    else:
        real = os.geteuid()
        monkeypatch.setattr(guardian.os, "geteuid", lambda: real + 1)
    for result in (machine.activate(), machine.send(), machine.run("status")):
        assert result.exit_code == 2
    assert machine.server.requests == []
    assert list(machine.state.iterdir()) == []


@pytest.mark.parametrize("name", ["registration.json", "state.json"])
@pytest.mark.parametrize("problem", ["mode", "symlink", "hardlink", "fifo"])
def test_unsafe_state_file_stops_the_send(registered, tmp_path, name, problem):
    path = registered.state / name
    if problem == "mode":
        path.chmod(0o640)
    elif problem == "hardlink":
        os.link(path, tmp_path / "second")
    else:
        moved = tmp_path / "moved"
        path.rename(moved)
        path.symlink_to(moved) if problem == "symlink" else os.mkfifo(path, 0o600)
    result = registered.send()
    assert result.exit_code == 2
    assert registered.server.requests == []


@pytest.mark.parametrize("problem", ["mode", "symlink"])
def test_unsafe_key_file_is_refused(machine, tmp_path, problem):
    if problem == "mode":
        machine.key_file.chmod(0o644)
    else:
        link = tmp_path / "key-link"
        link.symlink_to(machine.key_file)
        machine.key_file = link
    assert machine.activate().exit_code == 2
    assert machine.server.requests == []


def test_writing_replaces_a_link_and_leaves_its_target(machine, tmp_path):
    target = tmp_path / "victim"
    target.write_text("keep")
    (machine.state / "registration.json").symlink_to(target)
    assert machine.activate().exit_code == 0
    assert target.read_text() == "keep"
    assert not (machine.state / "registration.json").is_symlink()


def test_failed_write_keeps_the_old_file_and_no_temporary(registered, monkeypatch):
    before = (registered.state / "state.json").read_text()

    def full(*args, **kwargs):
        raise OSError(28, "no space")

    monkeypatch.setattr(guardian.os, "replace", full)
    result = registered.send()
    assert result.exit_code == 1
    assert (registered.state / "state.json").read_text() == before
    assert sorted(p.name for p in registered.state.iterdir()) == ["registration.json", "state.json"]


@pytest.mark.parametrize("call", ["open", "fsync", "replace"])
def test_a_failed_registration_never_mixes_two_keys(registered, monkeypatch, call):
    """Whichever write fails, the stored key and token are both old or both new."""
    path = registered.state / "registration.json"
    before = json.loads(path.read_text())
    server = registered.server
    new_key = "HS-SOLO-WXYZ-WXYZ-WXYZ-WXYZ"
    new_token = before["token"].replace(".web-01.", ".web-02.")
    answer = {"token": new_token}
    answer |= {name: before[name] for name in ("refresh_after", "expires_at")}
    registered.key_file.write_text(new_key + "\n")
    real = getattr(os, call)
    seen = set()
    for failing in range(1, 16):
        calls = itertools.count(1)

        def flaky(*args, _calls=calls, _failing=failing, **kwargs):
            if next(_calls) == _failing:
                raise OSError(28, "no space")
            return real(*args, **kwargs)

        server.answers = [httpx.Response(200, json=answer)]
        with monkeypatch.context() as patched:
            patched.setattr(guardian.os, call, flaky)
            registered.activate("web-02", "--replace")
        stored = json.loads(path.read_text())
        pair = (stored["key"], stored["token"])
        assert pair in ((KEY, before["token"]), (new_key, new_token))
        assert not [name for name in os.listdir(registered.state) if name.startswith(".")]
        seen.add(pair)
        path.write_text(json.dumps(before) + "\n")
    assert len(seen) == 2


def test_registering_again_keeps_the_public_name_only_for_the_same_machine(registered):
    registered.send("--slug", "my-server")
    registered.activate()
    assert registered.saved()["slug"] == "my-server"
    assert registered.activate("web-02", "--replace").exit_code == 0
    assert registered.saved() == {
        "node_id": "web-02",
        "slug": None,
        "last_success": None,
        "unpublished": False,
        "maybe_public": [],
    }


# ── Every failure in the design table ────────────────────────────────────────


@pytest.mark.parametrize(
    "answer",
    [
        httpx.ConnectError("x"),
        httpx.ReadTimeout("x"),
        *(httpx.Response(code) for code in (408, 429, 500, 502, 503)),
        httpx.Response(200, text="not json"),
        httpx.Response(200, json={"status": "unknown"}),
        httpx.Response(200, content=b"x" * 100_000),
    ],
)
def test_temporary_failure_exits_1_and_the_next_run_sends_only_the_latest(registered, answer):
    before = registered.saved()
    registered.server.answers = [answer]
    assert registered.send().exit_code == 1
    assert registered.saved() == before

    registered.server.now += 900
    registered.report()
    registered.server.requests.clear()
    assert registered.send().exit_code == 0
    [body] = registered.server.bodies()
    scanned = body["posture_summary"]["payload"]["scan"]["scanned_at"]
    assert scanned == guardian._format_time(START + 900)


def test_the_request_has_a_10_second_timeout(registered, monkeypatch):
    seen = {}
    real = httpx.Client

    def client(**kwargs):
        seen.update(kwargs)
        return real(**kwargs)

    monkeypatch.setattr(guardian.httpx, "Client", client)
    registered.send()
    assert (seen["timeout"], seen["follow_redirects"], seen["trust_env"]) == (10.0, False, False)


def dripping_server():
    """A real local server that never finishes its headers but never goes quiet either."""
    listener = socket.create_server(("127.0.0.1", 0))

    def serve():
        connection, _ = listener.accept()
        with connection:
            connection.sendall(b"HTTP/1.1 200 OK\r\n")
            try:
                for number in range(100):
                    connection.sendall(b"X-%d: y\r\n" % number)
                    time.sleep(0.05)
            except OSError:
                pass

    threading.Thread(target=serve, daemon=True).start()
    return listener


def test_the_deadline_also_holds_while_headers_arrive(registered, monkeypatch):
    class Local(httpx.HTTPTransport):
        def handle_request(self, request):
            local = httpx.Request(
                "POST", f"http://127.0.0.1:{port}/", content=b"", extensions=request.extensions
            )
            return super().handle_request(local)

    with dripping_server() as listener:
        port = listener.getsockname()[1]
        monkeypatch.setattr(guardian, "_transport", Local())
        monkeypatch.setattr(guardian, "TIMEOUT_SECONDS", 0.5)
        started = time.monotonic()
        result = registered.send()
        assert time.monotonic() - started < 2
    assert result.exit_code == 1
    assert "too slow" in result.output


class Overlap:
    """A send that is held inside its renewal request while another command starts."""

    def __init__(self, machine):
        self.machine = machine
        self.server = machine.server
        self.reached, self.go_on = threading.Event(), threading.Event()
        self.server.now += 7 * DAY  # renewal is due, so the send writes the registration
        machine.report()
        self.normal = FakeServer.__call__
        self.errors = []

    def held(self, request):
        if request.url.path == guardian.REFRESH_PATH:
            self.reached.set()
            assert self.go_on.wait(5)
        return self.normal(self.server, request)

    def thread(self, call, *args):
        def work():
            try:
                call(*args)
            except guardian.GuardianError as error:
                self.errors.append(error)

        thread = threading.Thread(target=work, daemon=True)
        thread.start()
        return thread

    def run(self, call, *args):
        guardian._transport.server = self.held
        sending = self.thread(
            guardian.send, self.machine.scan, self.machine.warning, self.machine.home, None
        )
        assert self.reached.wait(5)
        other = self.thread(call, *args)
        other.join(0.3)
        assert other.is_alive()  # it waits for the send
        self.go_on.set()
        sending.join(5)
        other.join(5)
        assert not sending.is_alive() and not other.is_alive()
        assert self.errors == []


def test_deactivate_during_a_send_leaves_nothing_behind(registered):
    Overlap(registered).run(guardian.deactivate)
    assert list(registered.state.iterdir()) == []


def test_activate_with_another_key_during_a_send_keeps_the_new_one(registered, monkeypatch):
    other_key = "HS-SOLO-WXYZ-WXYZ-WXYZ-WXYZ"
    overlap = Overlap(registered)
    accept = overlap.normal

    def normal(server, request):
        body = json.loads(request.content)
        if body.get("license_key") == other_key:
            body["license_key"] = KEY
            request = httpx.Request("POST", request.url, json=body)
        return accept(server, request)

    overlap.normal = normal
    registered.key_file.write_text(other_key + "\n")
    overlap.run(guardian.activate, "web-02", str(registered.key_file))
    stored = json.loads((registered.state / "registration.json").read_text())
    assert stored["key"] == other_key
    assert ".web-02." in stored["token"]
    assert registered.saved()["node_id"] == "web-02"


@pytest.mark.parametrize("command", ["activate", "send", "unpublish", "publish", "deactivate"])
def test_a_command_that_waits_too_long_changes_nothing(registered, monkeypatch, command):
    monkeypatch.setattr(guardian, "LOCK_WAIT_SECONDS", 0.1)
    before = {p.name: p.read_bytes() for p in registered.state.iterdir()}
    with guardian.open_store():
        result = {
            "activate": registered.activate,
            "send": registered.send,
        }.get(command, lambda: registered.run(command))()
    assert result.exit_code == 1
    assert "still running; nothing was changed" in result.output
    assert {p.name: p.read_bytes() for p in registered.state.iterdir()} == before
    assert registered.server.requests == []


def test_renewal_happens_when_due(registered):
    registered.server.now += 7 * DAY
    registered.report()
    assert registered.send().exit_code == 0
    paths = [request.url.path for request in registered.server.requests]
    assert paths == [guardian.REFRESH_PATH, guardian.HEARTBEAT_PATH]
    assert registered.server.bodies()[1]["entitlement_token"].startswith("token.0002.")
    registered.send()
    assert len(registered.server.requests) == 3


def test_failed_renewal_keeps_sending_only_while_the_registration_is_valid(registered):
    registered.server.now += 8 * DAY
    registered.report()
    registered.server.answers = [httpx.Response(503)]
    result = registered.send()
    assert result.exit_code == 0
    assert "renewal failed" in result.stderr

    registered.server.now += 7 * DAY
    registered.report()
    registered.server.requests.clear()
    registered.server.answers = [httpx.Response(503)]
    assert registered.send().exit_code == 1
    assert [r.url.path for r in registered.server.requests] == [guardian.REFRESH_PATH]


@pytest.mark.parametrize(
    ("code", "hint"),
    [
        ("license_expired", "cancelled or has expired"),
        ("license_revoked", "cancelled"),
        ("license_inactive", "not active"),
        ("node_limit_exceeded", "maximum number of machines"),
        ("invalid_license_key", "not accepted"),
        ("something_new", "HTTP 403"),
    ],
)
def test_refused_licence_exits_2_with_a_next_step(registered, code, hint):
    refusal = httpx.Response(403, json={"error": code})
    registered.server.answers = [refusal]
    result = registered.activate()
    assert result.exit_code == 2
    assert hint in result.output

    registered.server.now += 7 * DAY
    registered.report()
    registered.server.requests.clear()
    registered.server.answers = [httpx.Response(403, json={"error": code})]
    result = registered.send()
    assert result.exit_code == 2
    assert hint in result.output
    assert len(registered.server.requests) == 1


@pytest.mark.parametrize(
    ("status", "code"),
    [(401, "entitlement_required"), (403, "entitlement_revoked_epoch")],
)
def test_refused_registration_says_activate_again(registered, status, code):
    registered.server.answers = [httpx.Response(status, json={"error": code})]
    result = registered.send()
    assert result.exit_code == 2
    assert "run activate again" in result.output


def test_taken_public_name_exits_2_and_is_not_saved(registered):
    result = registered.send("--slug", "taken-name")
    assert result.exit_code == 2
    assert "another --slug" in result.output
    assert registered.saved()["slug"] is None


@pytest.mark.parametrize("slug", ["ab", "-abc", "Upper", "a/b", "a" * 64, "abc\n"])
def test_bad_public_name_is_not_sent(registered, slug):
    assert registered.send("--slug", slug).exit_code == 2
    assert registered.server.requests == []


@pytest.mark.parametrize("which", ["scan", "warning"])
@pytest.mark.parametrize("problem", ["missing", "broken", "list", "deep", "old", "future", "naive"])
def test_bad_report_is_not_sent(registered, which, problem):
    path = getattr(registered, which)
    field = {"scan": "timestamp", "warning": "generated_at"}[which]
    data = json.loads(path.read_text())
    if problem == "missing":
        path.unlink()
    elif problem in ("broken", "list", "deep"):
        path.write_text({"broken": '{"a":', "list": "[]", "deep": "[" * 200_000}[problem])
    else:
        times = {
            "old": stamp(START - DAY - 1),
            "future": stamp(START + 3600),
            "naive": (datetime.fromtimestamp(START, UTC) - timedelta(0)).strftime("%FT%T"),
        }
        path.write_text(json.dumps(data | {field: times[problem]}))
    for extra in ([], ["--dry-run"]):
        result = registered.send(*extra)
        assert result.exit_code == 3
        assert "othing was sent" in result.output
        assert str(path) not in result.output
    assert registered.server.requests == []
    assert registered.saved()["last_success"] is None


def many_findings(count):
    return [
        {
            "id": f"CVE-2026-{number}",
            "scanner": "trivy",
            "severity": "critical" if number == 0 else "low",
            "title": "t",
            "description": "d" * 1_200,
            "affected": "a",
            "in_cisa_kev": number == 0,
            "metadata": {"severity_unknown": True} if number == 1 else {},
        }
        for number in range(count)
    ]


def test_the_report_of_an_ordinary_server_with_kernel_headers_is_sent(registered):
    """More than 30,000 findings, about 40 MB: the size seen on an up-to-date Ubuntu 24.04."""
    findings = many_findings(31_619)
    registered.scan.write_text(json.dumps(clean_scan() | {"findings": findings}))
    assert registered.scan.stat().st_size > 40_000_000
    result = registered.send()
    assert result.exit_code == 0, result.output
    [body] = registered.server.bodies()
    assert body["posture_summary"]["payload"]["scan"]["kev_open"] == 1
    assert body["posture_summary"]["payload"]["scan"]["counts"]["critical"] == 1
    assert body["posture_summary"]["payload"]["scan"]["counts"]["low"] == 31_617
    assert body["posture_summary"]["payload"]["scan"]["counts"]["high"] is None  # one unknown


def test_reading_keeps_only_what_is_counted(tmp_path):
    path = tmp_path / "scan.json"
    path.write_text(json.dumps(clean_scan() | {"findings": many_findings(2)}))
    assert guardian._read_report(path, "--scan")["findings"] == [
        {"severity": "critical", "in_cisa_kev": True, "metadata": {}},
        {"severity": "low", "in_cisa_kev": False, "metadata": {"severity_unknown": True}},
    ]


@pytest.mark.parametrize("which", ["scan", "warning"])
def test_a_too_large_report_says_so(registered, monkeypatch, which):
    path = getattr(registered, which)
    monkeypatch.setattr(
        guardian,
        "MAX_REPORT_BYTES",
        max(p.stat().st_size for p in (registered.scan, registered.warning)),
    )
    path.write_text(path.read_text() + " " * 4_000)
    result = registered.send()
    assert result.exit_code == 3
    assert "too large" in result.output
    assert str(path) not in result.output
    assert registered.server.requests == []


def test_a_pipe_as_report_does_not_hang(registered):
    registered.scan.unlink()
    os.mkfifo(registered.scan)
    assert registered.send().exit_code == 3


def test_send_before_registration_exits_2(machine):
    result = machine.send()
    assert result.exit_code == 2
    assert "guardian activate" in result.output
    assert machine.server.requests == []


# ── Status and the whole life ────────────────────────────────────────────────


def test_status_before_registration(machine):
    assert machine.run("status").exit_code == 2


def test_from_registration_to_cancellation(machine):
    server = machine.server
    assert machine.activate().exit_code == 0
    assert "never" in machine.run("status").output
    assert "Trust page: none" in machine.send().output
    assert server.page("my-server") is None

    sent = machine.send("--slug", "my-server")
    assert "https://hardshell.aoifuture.com/trust/my-server" in sent.output
    assert server.page("my-server") == "alive"

    server.now += guardian.STALE_AFTER_SECONDS
    assert server.page("my-server") == "alive"
    assert "stale" not in machine.run("status").output
    server.now += 1
    assert server.page("my-server") == "stale"
    assert "stale" in machine.run("status").output

    machine.report()
    assert machine.send().exit_code == 0  # the saved public name is used
    assert server.page("my-server") == "alive"
    status = machine.run("status")
    assert status.exit_code == 0
    assert guardian._format_time(server.now) in status.output
    assert "/trust/my-server" in status.output

    server.cancelled = True
    server.now += 7 * DAY
    machine.report()
    server.requests.clear()
    result = machine.send()
    assert result.exit_code == 2
    assert "cancelled" in result.output
    assert [r.url.path for r in server.requests] == [guardian.REFRESH_PATH]
    assert server.page("my-server") == "stale"


# ── Deactivate ───────────────────────────────────────────────────────────────


def test_local_only_deletes_everything_and_says_what_the_server_keeps(registered, caplog):
    caplog.set_level(logging.DEBUG)
    registered.send("--slug", "my-server")
    token = json.loads((registered.state / "registration.json").read_text())["token"]
    registered.server.requests.clear()
    result = registered.local_only()
    assert result.exit_code == 0
    assert list(registered.state.iterdir()) == []
    assert registered.server.requests == []
    shown = result.output + caplog.text
    assert KEY not in shown and token not in shown
    assert not any(part in shown for part in token.split(".") if len(part) > 8)
    for part in (
        "not contacted",
        "/trust/my-server",
        "stays valid until",
        "not cancel",
        "STILL PUBLIC",
    ):
        assert part in result.output
    assert guardian._format_time(START + 14 * DAY) in result.output

    assert registered.send().exit_code == 2
    again = registered.run("deactivate", "--local-only")
    assert again.exit_code == 0 and "Nothing was stored" in again.output
    assert registered.activate().exit_code == 0


@pytest.mark.parametrize("name", ["registration.json", "state.json"])
@pytest.mark.parametrize("problem", ["missing", "damaged", "open", "link"])
def test_local_only_works_on_damaged_storage(registered, tmp_path, name, problem):
    path = registered.state / name
    target = tmp_path / "target"
    target.write_text(MARK)
    if problem == "damaged":
        path.write_text(MARK)
    elif problem == "open":
        path.chmod(0o644)
    else:
        path.unlink()
        if problem == "link":
            path.symlink_to(target)
    result = registered.local_only()
    assert result.exit_code == 0
    assert list(registered.state.iterdir()) == []
    assert target.read_text() == MARK
    assert MARK not in result.output


def test_local_only_removes_leftovers_and_only_its_own_files(registered):
    old = ("key", "token", ".key." + "a" * 16, ".token." + "0" * 16)
    for name in (*old, ".registration.json." + "1" * 16, ".state.json." + "f" * 16):
        (registered.state / name).write_text(KEY)
    others = {"notes.txt", ".key.short", "key.bak"}
    for name in others:
        (registered.state / name).write_text("mine")
    assert registered.local_only().exit_code == 0
    assert {path.name for path in registered.state.iterdir()} == others


def test_local_only_reports_a_file_it_could_not_delete(registered):
    (registered.state / "state.json").unlink(missing_ok=True)
    (registered.state / "state.json").mkdir()
    result = registered.local_only()
    assert result.exit_code == 2
    assert "state.json could not be deleted" in result.output
    assert "Deleted" not in result.output
    assert not (registered.state / "registration.json").exists()


# ── Taking the page down, showing it again, removing the registration ────────

PAGE = "https://hardshell.aoifuture.com/trust/my-server"


@pytest.fixture
def public(registered):
    """A registered machine whose page is public."""
    assert registered.send("--slug", "my-server").exit_code == 0
    assert registered.server.page("my-server") == "alive"
    registered.server.requests.clear()
    return registered


def stored_files(machine):
    return {path.name: path.read_bytes() for path in machine.state.iterdir()}


def test_unpublish_then_publish(public):
    server = public.server
    result = public.run("unpublish")
    assert result.exit_code == 0, result.output
    assert server.page("my-server") is None
    assert f"Checked: {PAGE} can no longer be opened." in result.output
    assert [(r.method, r.url.path) for r in server.requests] == [
        ("POST", guardian.UNPUBLISH_PATH),
        ("GET", "/trust/my-server"),
        ("GET", "/trust/my-server.json"),
    ]
    assert server.bodies(guardian.UNPUBLISH_PATH) == [{"license_key": KEY, "node_id": "web-01"}]
    assert "unpublished" in public.run("status").output
    assert public.run("unpublish").exit_code == 0  # may be repeated

    server.requests.clear()
    sent = public.send()  # the timer goes on, without the name
    assert sent.exit_code == 0 and "Trust page: unpublished" in sent.output
    assert "public_slug" not in server.bodies()[0]
    assert "public_slug" not in json.loads(public.send("--dry-run").output)["send"]["body"]
    assert server.page("my-server") is None

    result = public.run("publish")
    assert result.exit_code == 0, result.output
    assert f"Checked: {PAGE} can be opened." in result.output
    server.requests.clear()
    assert f"Trust page: {PAGE}" in public.send().output
    assert server.bodies()[0]["public_slug"] == "my-server"


def test_a_slug_in_a_timer_does_not_publish_again(public):
    public.run("unpublish")
    public.server.requests.clear()
    result = public.send("--slug", "my-server")
    assert result.exit_code == 0
    assert "guardian publish" in result.stderr
    assert "public_slug" not in public.server.bodies()[0]
    assert "guardian publish" in public.send("--slug", "my-server", "--dry-run").stderr


def test_send_follows_a_page_unpublished_elsewhere(public):
    public.server.unpublished.add("web-01")
    result = public.send("--slug", "other-name")
    assert result.exit_code == 0 and "guardian publish" in result.stderr
    assert public.saved()["unpublished"] is True
    assert public.saved()["slug"] == "my-server"  # the refused name is not kept
    public.server.unpublished.clear()
    assert f"Trust page: {PAGE}" in public.send().output
    assert public.saved()["unpublished"] is False


def test_nothing_reads_as_public_while_the_page_is_unpublished(public):
    before = public.run("status").output
    assert PAGE in before and "as of the last answer from the server" in before

    def shown(*results):
        text = "".join(result.output for result in results)
        assert "Trust page: unpublished" in text
        assert PAGE not in text and "a published page" not in text

    # Taken down from another machine: the next send learns it, and status follows.
    public.server.unpublished.add("web-01")
    shown(public.send(), public.run("status"))
    # Taken down here, with and without an old --slug in the timer, also long after the last send.
    public.server.unpublished.clear()
    public.send()
    assert public.run("unpublish").exit_code == 0
    shown(public.run("status"))
    shown(public.send())
    shown(public.send("--slug", "my-server"))
    state = public.saved()
    state["last_success"] -= 2 * 3600
    (public.state / "state.json").write_text(json.dumps(state))
    late = public.run("status")
    shown(late)
    assert "more than 61 minutes ago)" in late.output


def test_a_name_without_a_page_is_not_shown_as_a_page(public):
    public.run("unpublish")
    public.server.unpublished.clear()  # allowed again elsewhere, after the name was lost
    public.server.beats["web-01"]["slug"] = None
    result = public.send()
    assert "Trust page: none" in result.output and PAGE not in result.output
    assert "Trust page: none" in public.run("status").output


def test_an_older_state_file_means_published(public):
    state = public.saved()
    del state["unpublished"]
    (public.state / "state.json").write_text(json.dumps(state))
    assert f"Trust page: {PAGE}" in public.run("status").output


def test_registering_again_keeps_the_page_unpublished(public):
    public.run("unpublish")
    assert public.activate().exit_code == 0
    assert public.saved()["unpublished"] is True


def test_publish_under_another_name(public):
    result = public.run("publish", "--slug", "new-name")
    assert result.exit_code == 0
    assert public.server.page("new-name") == "alive"
    assert public.server.page("my-server") is None
    assert public.saved()["slug"] == "new-name"
    assert public.run("publish", "--slug", "taken-name").exit_code == 2
    assert public.saved()["slug"] == "new-name"


@pytest.mark.parametrize("slug", ["ab", "Upper", "a/b"])
def test_publish_does_not_send_a_bad_name(public, slug):
    assert public.run("publish", "--slug", slug).exit_code == 2
    assert public.server.requests == []


@pytest.mark.parametrize("extra", [[], ["--slug", "my-server"]])
def test_publish_before_the_first_send_waits_for_it(registered, extra):
    registered.run("unpublish")
    result = registered.run("publish", *extra)
    assert result.exit_code == 0
    assert "after the next hardshell guardian send" in result.output
    assert ("--slug" in result.output) is (not extra)
    assert not any(r.method == "GET" for r in registered.server.requests)
    registered.send("--slug", "my-server")
    assert registered.server.page("my-server") == "alive"


def test_publish_needs_a_valid_licence_but_stopping_does_not(public):
    public.server.cancelled = True
    assert public.run("unpublish").exit_code == 0
    refused = public.run("publish")
    assert refused.exit_code == 2 and "cancelled" in refused.output
    assert public.saved()["unpublished"] is True
    assert public.run("deactivate").exit_code == 0


def test_publish_with_a_lost_answer_does_not_claim_either(public):
    public.run("unpublish")
    public.server.answers = [httpx.ReadTimeout("x")]
    result = public.run("publish")
    assert result.exit_code == 1
    assert "NOT CONFIRMED: cannot reach the server" in result.output
    assert f"The trust page {PAGE} may be PUBLIC now." in result.output


def test_deactivate_unpublishes_unregisters_and_deletes(public, caplog):
    caplog.set_level(logging.DEBUG)
    result = public.run("deactivate")
    assert result.exit_code == 0, result.output
    assert public.server.bodies(guardian.DEACTIVATE_PATH) == [
        {"license_key": KEY, "node_id": "web-01"}
    ]
    assert "web-01" not in public.server.machines
    assert public.server.page("my-server") is None
    assert stored_files(public) == {}
    assert f"Checked: {PAGE} can no longer be opened." in result.output
    assert "not cancel" in result.output
    assert KEY not in result.output + caplog.text
    # registering the same name again does not bring the page back by itself
    assert public.activate().exit_code == 0
    assert "guardian publish" in public.send("--slug", "my-server").stderr
    assert public.server.page("my-server") is None
    assert public.run("publish").exit_code == 0
    assert public.server.page("my-server") == "alive"


FAILURES = [
    (httpx.ConnectError(f"{MARK}"), 1),
    (httpx.ReadTimeout(f"{MARK}"), 1),
    (httpx.Response(500, text=MARK), 1),
    (httpx.Response(429, json={"error": MARK}), 1),
    (httpx.Response(302, headers={"Location": f"https://x.invalid/{MARK}"}), 1),
    (httpx.Response(200, text=MARK), 1),
    (httpx.Response(200, json={"status": MARK}), 1),
    (httpx.Response(403, json={"error": "invalid_license_key"}), 2),
    (httpx.Response(404, json={"error": "node_not_activated"}), 2),
    (httpx.Response(404, json={"error": "not_found"}), 2),
]


@pytest.mark.parametrize("command", ["unpublish", "deactivate"])
@pytest.mark.parametrize(("answer", "code"), FAILURES)
def test_a_failed_stop_keeps_the_key_and_says_the_page_is_public(public, command, answer, code):
    before = stored_files(public)
    public.server.answers = [answer]
    result = public.run(command)
    assert result.exit_code == code
    assert f"{PAGE} must be taken as STILL PUBLIC" in result.stderr
    assert "unpublished the trust page" not in result.output
    assert MARK not in result.output and KEY not in result.output
    assert stored_files(public) == before
    assert public.run(command).exit_code == 0  # the same command again


def test_an_older_server_does_not_pass_for_success(public):
    public.server.old = True
    before = stored_files(public)
    result = public.run("unpublish")
    assert result.exit_code == 2 and "does not offer this operation yet" in result.output
    result = public.run("deactivate")
    assert result.exit_code == 2
    assert "STILL PUBLIC" in result.output and "removed the registration" in result.output
    after = stored_files(public)
    assert after.pop("registration.json") == before["registration.json"]
    assert public.saved()["maybe_public"] == ["my-server"]


@pytest.mark.parametrize("command", ["unpublish", "deactivate"])
def test_a_page_still_in_a_cache_is_checked_again(public, monkeypatch, command):
    waits = []
    real = time.sleep  # other threads of the tests sleep too
    monkeypatch.setattr(guardian, "PAGE_CACHE_SECONDS", 31.0)
    monkeypatch.setattr(time, "sleep", lambda s: waits.append(s) if s == 31.0 else real(s))
    public.server.cached_pages = 1
    result = public.run(command)
    assert result.exit_code == 0 and "can no longer be opened" in result.output
    assert waits == [31.0]


@pytest.mark.parametrize("command", ["unpublish", "deactivate"])
def test_a_page_that_stays_is_reported(public, command):
    public.server.cached_pages = 9
    result = public.run(command)
    assert result.exit_code == 1
    assert "accepted the change" in result.stderr and "can STILL be opened" in result.stderr


@pytest.mark.parametrize(
    "seen",
    [httpx.ConnectError("x"), httpx.Response(503), httpx.Response(404, text="proxy error")],
)
def test_an_unclear_check_is_not_called_hidden(public, seen):
    done = httpx.Response(200, json={"status": "unpublished", "reserved_slug": "my-server"})
    public.server.answers = [done, seen, seen, seen, seen]
    result = public.run("unpublish")
    assert result.exit_code == 1
    assert "could not be checked" in result.stderr
    assert "no longer" not in result.output
    assert public.saved()["unpublished"] is True


@pytest.mark.parametrize("command", ["unpublish", "deactivate"])
@pytest.mark.parametrize("gone_first", [True, False])
def test_one_address_gone_and_the_other_unreachable_is_unclear(public, command, gone_first):
    status = {"unpublish": "unpublished", "deactivate": "deactivated"}[command]
    answer = {"status": status, "reserved_slug": "my-server", "page": "unpublished"}
    pair = [httpx.Response(404, json={"error": "not_found"}), httpx.ConnectError("x")]
    if not gone_first:
        pair.reverse()
    public.server.answers = [httpx.Response(200, json=answer), *pair, *pair]
    result = public.run(command)
    assert result.exit_code == 1
    assert "accepted the change" in result.stderr and "could not be checked" in result.stderr
    assert "no longer" not in result.output
    assert public.server.answers == []  # both addresses were asked, twice


@pytest.mark.parametrize(
    ("problem", "text"),
    [(KeyboardInterrupt(), "not checked to the end"), (RuntimeError(MARK), "RuntimeError")],
)
def test_a_check_that_breaks_off_says_what_is_known(public, monkeypatch, problem, text):
    def fail(slug):
        raise problem

    monkeypatch.setattr(guardian, "_page_shown", fail)
    result = public.run("unpublish")
    assert result.exit_code == 1
    assert "accepted the change" in result.stderr and text in result.stderr
    assert PAGE in result.stderr and MARK not in result.output


def test_only_the_html_page_hidden_is_not_enough(public):
    done = httpx.Response(200, json={"status": "unpublished", "reserved_slug": "my-server"})
    gone = httpx.Response(404, json={"error": "not_found"})
    public.server.answers = [done, gone, httpx.Response(200), gone, httpx.Response(200)]
    assert "STILL be opened" in public.run("unpublish").output


def test_a_machine_without_a_page_can_stop_too(registered):
    for command in ("unpublish", "deactivate"):
        result = registered.run(command)
        assert result.exit_code == 0
        assert "No address was checked" in result.output
    assert stored_files(registered) == {}


@pytest.mark.parametrize("failure", ["unpublish", "publish"])
def test_a_full_disk_does_not_hide_what_the_server_did(public, monkeypatch, failure):
    def full(*_):
        raise guardian.GuardianError("cannot write", guardian.EXIT_RETRY)

    monkeypatch.setattr(guardian.Store, "save_state", full)
    result = public.run(failure)
    assert result.exit_code == 1
    if failure == "publish":  # what cannot be noted before the request is not requested
        assert "NOT DONE: cannot write. Nothing was sent." in result.stderr
        assert public.server.requests == []
    else:
        assert "the server unpublished" in result.stderr


def spoil(machine, problem):
    path = machine.state / "registration.json"
    if problem == "missing":
        path.unlink()
    elif problem == "damaged":
        path.write_text(MARK)
    else:
        path.chmod(0o644)


@pytest.mark.parametrize("command", ["unpublish", "deactivate"])
@pytest.mark.parametrize("problem", ["missing", "damaged", "open"])
def test_without_a_usable_registration_the_page_counts_as_public(public, command, problem):
    spoil(public, problem)
    before = stored_files(public)
    public.server.cancelled = True  # activate would not help any more
    result = public.run(command)
    assert result.exit_code == 2
    assert "NOT DONE" in result.stderr and "STILL PUBLIC" in result.stderr
    assert "activate" not in result.output.replace("deactivate", "")
    advice = "deactivate --local-only --page-may-be-public" in result.stderr
    assert advice is (command == "deactivate" and problem == "damaged")
    assert ("sudo chmod 600" in result.stderr) is (problem == "open")
    assert MARK not in result.output
    assert stored_files(public) == before
    assert public.server.requests == []

    # what the text says to do works, also after the contract has ended
    assert "guardian deactivate --node-id <machine name> --key-file -" in result.stderr
    result = public.run("deactivate", "--node-id", "web-01", "--key-file", "-", stdin=KEY)
    assert result.exit_code == 0, result.output
    assert public.server.page("my-server") is None
    assert stored_files(public) == before
    assert ("--local-only --page-may-be-public" in result.output) is (problem == "damaged")
    assert ("sudo chmod 600" in result.output) is (problem == "open")


@pytest.mark.parametrize("command", ["unpublish", "deactivate"])
def test_without_the_state_directory_the_page_counts_as_public(public, monkeypatch, command):
    monkeypatch.setattr(guardian, "STATE_DIR", public.home / "none")
    result = public.run(command)
    assert result.exit_code == 2
    assert "does not exist; create it" in result.stderr
    assert "STILL PUBLIC" in result.stderr and "--node-id" in result.stderr


STOPS = [["unpublish"], ["deactivate"], ["deactivate", "--node-id", "web-01", "--key-file", "-"]]


@pytest.mark.parametrize("command", STOPS)
def test_waiting_for_another_command_says_the_page_is_public(public, monkeypatch, command):
    monkeypatch.setattr(guardian, "LOCK_WAIT_SECONDS", 0.1)
    before = stored_files(public)
    with guardian.open_store():
        result = public.run(*command, stdin=KEY)
    assert result.exit_code == 1
    assert "still running" in result.stderr and "STILL PUBLIC" in result.stderr
    assert f"Run hardshell guardian {command[0]} again" in result.stderr
    assert stored_files(public) == before and public.server.requests == []


BREAKS = [(KeyboardInterrupt(), "interrupted"), (RuntimeError(MARK), "RuntimeError")]


@pytest.mark.parametrize("command", STOPS)
@pytest.mark.parametrize("place", ["_lock", "_request"])
@pytest.mark.parametrize(("problem", "text"), BREAKS)
def test_breaking_off_says_the_page_is_public(public, monkeypatch, command, place, problem, text):
    def fail(*_):
        raise problem

    before = stored_files(public)
    with monkeypatch.context() as patch:
        patch.setattr(guardian, place, fail)
        result = public.run(*command, stdin=KEY)
    assert result.exit_code == 1
    assert text in result.stderr and "STILL PUBLIC" in result.stderr
    assert (PAGE in result.stderr) is (place == "_request")
    assert MARK not in result.output and KEY not in result.output
    assert stored_files(public) == before
    assert public.run(*command, stdin=KEY).exit_code == 0


@pytest.mark.parametrize(
    ("command", "place", "advice"),
    [("unpublish", "save_state", "unpublish again"), ("deactivate", "purge", "--local-only")],
)
@pytest.mark.parametrize(("problem", "text"), BREAKS)
def test_breaking_off_after_the_answer(public, monkeypatch, command, place, advice, problem, text):
    def fail(*_):
        raise problem

    with monkeypatch.context() as patch:
        patch.setattr(guardian.Store, place, fail)
        result = public.run(command)
    assert result.exit_code == 1
    assert "unpublished" in result.stderr and "STILL PUBLIC" not in result.stderr
    assert text in result.stderr and advice in result.stderr
    assert MARK not in result.output
    again = [command, "--local-only"] if command == "deactivate" else [command]
    assert public.run(*again).exit_code == 0
    assert public.server.page("my-server") is None


def test_a_reissued_key_is_told_how_to_stop(public):
    public.server.answers = [httpx.Response(403, json={"error": "invalid_license_key"})]
    result = public.run("unpublish")
    assert "STILL PUBLIC" in result.stderr and "--node-id" in result.stderr


@pytest.mark.parametrize("same_key", [True, False])
def test_deactivate_by_name_deletes_only_with_the_same_key(public, same_key):
    path = public.state / "registration.json"
    if not same_key:  # registered here under another licence, or before the key was reissued
        path.write_text(path.read_text().replace(KEY, OTHER_KEY))
    before = stored_files(public)
    result = public.run("deactivate", "--node-id", "web-01", "--key-file", "-", stdin=KEY)
    assert result.exit_code == 0, result.output
    assert KEY not in result.output and OTHER_KEY not in result.output
    assert "web-01" not in public.server.machines
    if same_key:
        assert stored_files(public) == {} and f"Checked: {PAGE}" in result.output
        return
    assert stored_files(public) == before
    assert "with another licence key" in result.output and "still active" in result.output
    assert "deactivate --local-only --page-may-be-public" in result.output  # accepted at once
    # the name stored here may be the other licence's: neither asked nor shown
    assert PAGE not in result.output
    assert [request.method for request in public.server.requests] == ["POST"]


def test_a_refused_removal_by_name_with_another_key_shows_no_foreign_page(public):
    before = stored_files(public)
    result = public.run("deactivate", "--node-id", "web-01", "--key-file", "-", stdin=OTHER_KEY)
    assert result.exit_code == 2
    assert "STILL PUBLIC" in result.stderr and PAGE not in result.output
    assert KEY not in result.output and OTHER_KEY not in result.output
    assert stored_files(public) == before


def test_an_old_slug_in_a_timer_does_not_rename(public):
    assert public.run("publish", "--slug", "new-name").exit_code == 0
    result = public.send("--slug", "my-server")
    assert result.exit_code == 0
    assert "Trust page: https://hardshell.aoifuture.com/trust/new-name" in result.stdout
    assert "publish --slug" in result.stderr
    assert public.saved()["slug"] == "new-name"
    assert "note" not in public.send("--slug", "new-name").stderr


def test_a_name_that_is_no_longer_reserved_is_forgotten(public):
    answer = {"status": "unpublished", "changed": False, "reserved_slug": None}
    public.server.answers = [httpx.Response(200, json=answer)]
    result = public.run("unpublish")
    assert result.exit_code == 0, result.output
    assert "my-server is no longer reserved" in result.output
    assert "choose another" in result.output and "publish --slug <public name>" in result.output
    assert "stays reserved" not in result.output
    assert "publish --slug <public name>" in result.output
    assert len(public.server.requests) == 1  # another machine's page may be there: not checked
    assert public.saved()["slug"] is None and public.saved()["unpublished"] is True


def test_deactivate_by_name_after_the_files_are_gone(public):
    local = public.local_only()
    assert "--node-id web-01 --key-file" in local.output
    public.server.cancelled = True
    result = public.run("deactivate", "--node-id", "web-01", "--key-file", public.key_file)
    assert result.exit_code == 0, result.output
    assert public.server.page("my-server") is None
    assert "Nothing was deleted from this machine" in result.output


def test_deactivate_by_name_leaves_another_machines_files(public):
    public.server.machines.add("old-01")
    before = stored_files(public)
    result = public.run("deactivate", "--node-id", "old-01", "--key-file", "-", stdin=KEY)
    assert result.exit_code == 0
    assert stored_files(public) == before
    assert public.server.page("my-server") == "alive"
    assert PAGE not in result.output


@pytest.mark.parametrize(
    "extra",
    [
        ["--node-id", "web-01"],
        ["--key-file", "-"],
        ["--node-id", KEY, "--key-file", "-"],
        ["--local-only", "--node-id", "web-01"],
        ["--local-only", "--key-file", "-"],
    ],
)
def test_deactivate_refuses_unclear_options(public, extra):
    before = stored_files(public)
    result = public.run("deactivate", *extra, stdin=KEY)
    assert result.exit_code == 2
    assert KEY not in result.output
    assert public.server.requests == [] and stored_files(public) == before


def test_deactivate_reports_a_file_left_behind_after_the_server_agreed(public):
    (public.state / "state.json").unlink()
    (public.state / "state.json").mkdir()
    result = public.run("deactivate")
    assert result.exit_code == 2
    assert "removed the registration" in result.output
    assert "state.json could not be deleted" in result.output


# ── The rest of the repository ───────────────────────────────────────────────


def test_guardian_is_loaded_only_by_its_own_commands():
    """The free commands must work the same with or without this module."""
    users = [
        path.name
        for path in (ROOT / "src/hardshell").rglob("*.py")
        if re.search(r"hardshell\.guardian|import guardian", path.read_text())
    ]
    assert users == ["cli.py"]
    top = ast.parse((ROOT / "src/hardshell/cli.py").read_text()).body
    imported = [ast.unparse(n) for n in top if isinstance(n, (ast.Import, ast.ImportFrom))]
    assert not any("guardian" in line for line in imported)


def test_systemd_example_matches_the_client():
    service = (ROOT / "operations/systemd/hardshell-guardian.service").read_text()
    timer = (ROOT / "operations/systemd/hardshell-guardian.timer").read_text()
    assert f"User={guardian.SERVICE_USER}" in service
    assert "ReadWritePaths=/etc/hardshell/guardian" in service
    assert "HS-" not in service and "Environment=" not in service
    assert "OnUnitActiveSec=15min" in timer


def test_scan_example_runs_every_12_hours_with_matching():
    service = (ROOT / "operations/systemd/hardshell-guardian-scan.service").read_text()
    timer = (ROOT / "operations/systemd/hardshell-guardian-scan.timer").read_text()
    sender = (ROOT / "operations/systemd/hardshell-guardian.service").read_text()
    guide = (ROOT / "docs/guardian.md").read_text()
    for text in (service, guide):
        assert "hardshell scan --scanner system,trivy --enrich --format json" in text
    assert "OnCalendar=*-*-* 03,15:20:00" in timer
    assert "WorkingDirectory=/var/lib/hardshell" in service
    watch = (ROOT / "operations/systemd/hardshell-guardian-watch.service").read_text()
    assert "WorkingDirectory=/var/lib/hardshell" in watch
    for unit, report in ((service, "scan.json"), (watch, "early-warning.json")):
        assert f".new.json {report} " in unit
        assert f" /var/lib/hardshell/{report} " in sender


def test_watch_example_runs_every_hour():
    """A source allows four requests an hour, so rarer runs leave most reports incomplete."""
    timer = (ROOT / "operations/systemd/hardshell-guardian-watch.timer").read_text()
    assert "OnCalendar=hourly" in timer


@pytest.mark.parametrize("unit, report", [("scan", "scan.json"), ("watch", "early-warning.json")])
@pytest.mark.parametrize(
    "code, writes, passed",
    [(0, True, True), (2, True, True), (2, False, False), (1, False, False), (1, True, False)],
)
def test_scan_example_accepts_exit_2_only_with_a_new_report(
    tmp_path, unit, report, code, writes, passed
):
    """The shell lines of the unit, run with a stand-in for hardshell (systemd is not used)."""
    service = (ROOT / f"operations/systemd/hardshell-guardian-{unit}.service").read_text()
    assert "SuccessExitStatus" not in service
    (line,) = re.findall(r"^ExecStart=/bin/sh -c '([^']+)'$", service, re.MULTILINE)
    fake = tmp_path / "hardshell"
    fake.write_text(
        '#!/bin/sh\nwhile [ "$1" != --output ]; do shift; done\n'
        + ('echo new > "$2"\n' if writes else "")
        + f"exit {code}\n"
    )
    fake.chmod(0o755)
    (tmp_path / report).write_text("old\n")
    (tmp_path / "scan.new.json").write_text("left over\n")
    (tmp_path / "warning.new.json").write_text("left over\n")
    script = line.replace("$$", "$").replace("/opt/hardshell/venv/bin/hardshell", str(fake))
    done = subprocess.run(["/bin/sh", "-c", script], cwd=tmp_path, check=False)
    assert (done.returncode == 0) is passed
    assert (tmp_path / report).read_text() == ("new\n" if passed else "old\n")


# ── A page that may be public is never called unpublished, and its key is kept ────


class Killed(BaseException):
    """Stands for SIGKILL: nothing in the client may catch it."""


def after_the_server_acted(monkeypatch, problem):
    """The server gets the request and acts on it, but the client never learns the answer."""
    real = guardian._request

    def request(method, path, body=None):
        if method == "GET":
            return real(method, path, body)
        real(method, path, body)
        raise problem

    monkeypatch.setattr(guardian, "_request", request)


LOST = guardian.GuardianError("cannot reach the server; try again later", guardian.EXIT_RETRY)
OUTCOMES = {
    "answer": None,
    "refused": httpx.Response(403, json={"error": "license_expired"}),
    "server error": httpx.Response(503, json={"error": "unavailable"}),
    "not understood": httpx.Response(200, json={}),
    "down": httpx.ConnectError("x"),
    "lost": LOST,
    "ctrl-c": KeyboardInterrupt(),
    "defect": RuntimeError(MARK),
    "killed": Killed(),
}
COMMANDS = {
    "publish": ["publish"],
    "publish --slug": ["publish", "--slug", "new-name"],
    "unpublish": ["unpublish"],
    "deactivate": ["deactivate"],
    "send": ["send"],
    "send --slug": ["send", "--slug", "my-server"],
    "activate": ["activate", "web-01"],
    "activate another": ["activate", "web-02"],
}


def begin(machine, start):
    if start != "new":
        assert machine.send("--slug", "my-server").exit_code == 0
    if start == "unpublished":
        assert machine.run("unpublish").exit_code == 0
    elif start == "unknown":
        with pytest.MonkeyPatch.context() as patch:
            after_the_server_acted(patch, LOST)
            assert machine.run("publish").exit_code == 1
        assert machine.saved()["maybe_public"] == ["my-server"]
    machine.server.requests.clear()


def run_command(machine, args):
    if args[0] == "send":
        return machine.send(*args[1:])
    if args[0] == "activate":
        return machine.activate(args[1])
    return machine.run(*args)


def public_names(server, contract="a"):
    """The names under which the machines of this contract have a public page now."""
    names = ("my-server", "new-name", "other-name")
    owned = [name for name in names if ("/" in server.slugs.get(name, "")) is (contract == "b")]
    return [name for name in owned if server.page(name)]


def stored_contract(machine):
    """The contract of the key that is stored here, or None without a readable one."""
    path = machine.state / "registration.json"
    text = path.read_text() if path.exists() else ""
    return "a" if KEY in text else "b" if OTHER_KEY in text else None


def use_other_key(machine):
    machine.server.keys[OTHER_KEY] = "b"
    machine.key_file.write_text(OTHER_KEY + "\n")


def assert_nothing_is_claimed_or_lost(machine, contract="a"):
    """What must hold in every cell of the table while the server shows a page."""
    if not public_names(machine.server, contract):
        return
    status = machine.run("status")
    assert status.exit_code == 0, status.output
    assert "Trust page: unpublished" not in status.output
    assert "Trust page: none" not in status.output
    before = stored_files(machine)
    requests = len(machine.server.requests)
    local = machine.run("deactivate", "--local-only")
    assert local.exit_code == 2 and "may be PUBLIC" in local.stderr
    assert stored_files(machine) == before and len(machine.server.requests) == requests


@pytest.mark.parametrize("start", ["new", "public", "unpublished", "unknown"])
@pytest.mark.parametrize("outcome", OUTCOMES)
@pytest.mark.parametrize("command", COMMANDS)
def test_table_of_commands_and_outcomes(registered, monkeypatch, command, outcome, start):
    begin(registered, start)
    problem = OUTCOMES[outcome]
    with monkeypatch.context() as patch:
        if isinstance(problem, httpx.Response | httpx.HTTPError):
            registered.server.answers = [problem]
        elif problem is not None:
            after_the_server_acted(patch, problem)
        try:
            output = run_command(registered, COMMANDS[command]).output
        except Killed:
            output = None
    registered.server.answers = []
    if output is not None:
        assert MARK not in output
        assert outcome != "killed" or not registered.server.requests
        if public_names(registered.server) and command.startswith("publish"):
            said = "published the trust page" if outcome == "answer" else "PUBLIC"
            assert said in output or outcome == "refused"
    assert_nothing_is_claimed_or_lost(registered)

    # The next successful send settles it, whatever has happened before.
    if (registered.state / "registration.json").exists() and registered.send().exit_code == 0:
        assert registered.saved()["maybe_public"] is None
        shown = registered.run("status").output
        for name in public_names(registered.server):
            assert f"Trust page: https://hardshell.aoifuture.com/trust/{name} (as of" in shown
        assert_nothing_is_claimed_or_lost(registered)


# The same table with two contracts. The machine names of a contract are its own, so the key
# decides whose page is meant, and a record made with one key says nothing about the other.

OTHER_HISTORY = ["never", "removed", "removed without a name", "public"]
BY_NAME_WITH_KEY = "deactivate --node-id web-01 --key-file -"


def other_contract(machine, history):
    """What the other contract did before under the same machine name, on another machine."""
    server = machine.server
    server.keys[OTHER_KEY] = "b"
    body = {"license_key": OTHER_KEY, "node_id": "web-01"}

    def post(path, body):
        answer = server(httpx.Request("POST", f"https://x{path}", json=body))
        assert answer.status_code == 200
        return answer.json()

    if history != "never":
        token = post(guardian.ACTIVATE_PATH, body)["token"]
        beat = {"entitlement_token": token, "interval_seconds": 60, "posture_summary": {}}
        named = {} if history == "removed without a name" else {"public_slug": "other-name"}
        post(guardian.HEARTBEAT_PATH, beat | named)
        if history != "public":
            post(guardian.DEACTIVATE_PATH, body)
    server.requests.clear()


def run_with(machine, monkeypatch, outcome, command):
    """The output, or None if the command was killed."""
    problem = OUTCOMES[outcome]
    with monkeypatch.context() as patch:
        if isinstance(problem, httpx.Response | httpx.HTTPError):
            machine.server.answers = [problem]
        elif problem is not None:
            after_the_server_acted(patch, problem)
        try:
            return command()
        except Killed:
            return None
        finally:
            machine.server.answers = []


def assert_first_page_is_not_denied(machine, *outputs):
    """While the first contract's page is public, no line may say anything else about it."""
    if "my-server" not in public_names(machine.server):
        return
    status = machine.run("status").output
    for line in "\n".join([*filter(None, outputs), status]).splitlines():
        if PAGE in line or "name my-server" in line:
            assert "PUBLIC" in line or f"Trust page: {PAGE}" in line, line


def assert_old_name_is_not_sent(machine):
    for request in machine.server.requests:
        body = json.loads(request.content or b"{}")
        if "/b." in body.get("entitlement_token", "") or body.get("license_key") == OTHER_KEY:
            assert body.get("public_slug") != "my-server"


@pytest.mark.parametrize("start", ["public", "unknown"])
@pytest.mark.parametrize("history", OTHER_HISTORY)
@pytest.mark.parametrize("outcome", OUTCOMES)
@pytest.mark.parametrize("command", [*COMMANDS, "deactivate by name"])
def test_table_after_the_key_of_another_contract(
    registered, monkeypatch, command, outcome, history, start
):
    begin(registered, start)
    other_contract(registered, history)
    use_other_key(registered)
    replaced = registered.activate("web-01", "--replace")
    assert replaced.exit_code == 0, replaced.output
    assert PAGE in replaced.output and "may be PUBLIC" in replaced.output
    assert BY_NAME_WITH_KEY in replaced.output
    assert "Trust page: NOT KNOWN" in registered.run("status").output

    def run():
        if command == "deactivate by name":
            args = ["deactivate", "--node-id", "web-01", "--key-file", "-"]
            return registered.run(*args, stdin=KEY).output
        return run_command(registered, COMMANDS[command]).output

    output = run_with(registered, monkeypatch, outcome, run)
    if "--slug my-server" not in " ".join(COMMANDS.get(command, [])):
        assert_old_name_is_not_sent(registered)
    if command != "deactivate by name":
        assert "my-server" in public_names(registered.server)
    assert_first_page_is_not_denied(registered, output)
    assert_nothing_is_claimed_or_lost(registered, "b")

    registered.server.requests.clear()
    if stored_contract(registered):
        known = "web-01/b" in registered.server.machines
        sent = registered.send()
        assert_old_name_is_not_sent(registered)
        if known:
            assert sent.exit_code == 0, sent.output  # the old name stops nothing
            assert registered.saved()["maybe_public"] is None
        else:  # taken off the list by the command above, without its answer
            assert sent.exit_code == 2 and "run activate again" in sent.output
        assert_first_page_is_not_denied(registered, sent.output)
        assert_nothing_is_claimed_or_lost(registered, "b")

    # What was said at the replacement works to the end.
    done = registered.run("deactivate", "--node-id", "web-01", "--key-file", "-", stdin=KEY)
    assert done.exit_code == 0 and "my-server" not in public_names(registered.server)


@pytest.mark.parametrize("start", ["public", "unpublished", "unknown"])
@pytest.mark.parametrize("problem", ["none", "missing", "damaged", "open"])
@pytest.mark.parametrize("outcome", OUTCOMES)
@pytest.mark.parametrize(
    ("node", "key", "history"),
    [("web-01", OTHER_KEY, history) for history in OTHER_HISTORY]
    + [("web-02", OTHER_KEY, "never"), ("web-02", KEY, "never")],
)
def test_table_of_replacements(
    registered, monkeypatch, node, key, history, outcome, problem, start
):
    begin(registered, start)
    other_contract(registered, history)
    registered.key_file.write_text(key + "\n")
    if problem != "none":
        spoil(registered, problem)
    before = stored_files(registered)
    shown = public_names(registered.server)
    first = registered.activate(node)
    if problem == "open" or (problem == "none" and start != "unpublished"):
        assert first.exit_code == 2 and "NOT DONE: nothing was sent or changed" in first.output
        assert stored_files(registered) == before and registered.server.requests == []
        assert not shown or (PAGE in first.output and "may be PUBLIC" in first.output)
        assert ("sudo chmod 600" in first.output) is (problem == "open")
        output = run_with(
            registered,
            monkeypatch,
            outcome,
            lambda: registered.activate(node, "--replace").output,
        )
        if problem == "open":
            assert stored_files(registered) == before and registered.server.requests == []
            assert "sudo chmod 600" in output
            return
    else:
        for name, text in before.items():  # the same start again, with the outcome to look at
            (registered.state / name).write_bytes(text)
        for name in set(stored_files(registered)) - set(before):
            (registered.state / name).unlink()
        output = run_with(
            registered, monkeypatch, outcome, lambda: registered.activate(node).output
        )
    assert public_names(registered.server) == shown
    changed = stored_files(registered).get("registration.json") != before.get("registration.json")
    if changed:
        assert outcome == "answer"
        assert PAGE in output and BY_NAME_WITH_KEY in output
        assert not shown or "may be PUBLIC" in output
        assert "Trust page: NOT KNOWN" in registered.run("status").output
        assert registered.saved()["slug"] is None
    else:
        assert outcome != "answer"
    if stored_contract(registered) or changed:
        assert_first_page_is_not_denied(registered, output)
    if changed:
        registered.server.requests.clear()
        sent = registered.send()
        assert sent.exit_code == 0, sent.output
        assert_old_name_is_not_sent(registered)
        assert all("public_slug" not in body for body in registered.server.bodies())
        assert_first_page_is_not_denied(registered, sent.output)
        if stored_contract(registered) == "b":
            assert_nothing_is_claimed_or_lost(registered, "b")


@pytest.mark.parametrize("start", ["public", "unpublished", "unknown"])
@pytest.mark.parametrize("when", ["before", "after"])
@pytest.mark.parametrize("write", [1, 2, 3])
def test_a_replacement_killed_between_two_writes(registered, monkeypatch, write, when, start):
    begin(registered, start)
    other_contract(registered, "public")
    use_other_key(registered)
    real, count = guardian.Store._write, []

    def killed(store, name, text):
        count.append(name)
        if len(count) == write and when == "before":
            raise Killed
        real(store, name, text)
        if len(count) == write:
            raise Killed

    with monkeypatch.context() as patch:
        patch.setattr(guardian.Store, "_write", killed)
        with pytest.raises(Killed):
            registered.activate("web-01", "--replace")
    status = registered.run("status").output
    if (write, when) != (1, "before"):
        assert "Trust page: NOT KNOWN" in status
        if (write, when) != (3, "after"):
            assert PAGE in status  # nobody has read a notice yet
    assert_first_page_is_not_denied(registered)
    if stored_contract(registered) == "b" or start != "unpublished":
        assert registered.run("deactivate", "--local-only").exit_code == 2
    registered.server.requests.clear()
    assert registered.send().exit_code == 0
    assert_old_name_is_not_sent(registered)
    assert_first_page_is_not_denied(registered)
    assert_nothing_is_claimed_or_lost(registered, stored_contract(registered))


def test_a_replacement_that_cannot_be_saved_leaves_the_old_key(public, monkeypatch):
    use_other_key(public)
    before = stored_files(public)["registration.json"]

    def fail(store, registration):
        raise guardian.GuardianError("cannot write", guardian.EXIT_RETRY)

    with monkeypatch.context() as patch:
        patch.setattr(guardian.Store, "save_registration", fail)
        assert public.activate("web-01", "--replace").exit_code == 1
    assert stored_files(public)["registration.json"] == before
    status = public.run("status").output
    assert "Trust page: NOT KNOWN" in status and PAGE in status


@pytest.mark.parametrize("start", ["new", "public", "unpublished", "unknown"])
def test_the_same_key_again_keeps_the_record(registered, start):
    begin(registered, start)
    before = registered.saved()
    result = registered.activate()
    assert result.exit_code == 0 and "PUBLIC" not in result.output
    assert registered.saved() == before


def test_a_reissued_key_of_the_same_contract_finds_its_page_again(public):
    public.server.keys = {OTHER_KEY: "a"}
    public.key_file.write_text(OTHER_KEY + "\n")
    assert public.activate("web-01", "--replace").exit_code == 0
    assert "Trust page: NOT KNOWN" in public.run("status").output
    assert public.send().exit_code == 0
    assert f"Trust page: {PAGE}" in public.run("status").output


@pytest.mark.parametrize("start", ["public", "unpublished", "unknown"])
def test_after_a_reissue_the_first_advice_is_accepted(registered, start):
    begin(registered, start)
    registered.server.keys = {OTHER_KEY: "a"}
    args = ["deactivate", "--node-id", "web-01", "--key-file", "-"]
    done = registered.run(*args, stdin=OTHER_KEY)
    assert done.exit_code == 0, done.output
    [advice] = re.findall(r"delete it here with: hardshell guardian (.+)", done.output)
    assert ("--page-may-be-public" in advice) is (start != "unpublished")
    assert registered.run(*advice.split()).exit_code == 0
    assert stored_files(registered) == {}


@pytest.mark.parametrize("problem", [KeyboardInterrupt(), RuntimeError(MARK)])
def test_the_advice_for_files_left_after_a_removal_is_accepted(public, monkeypatch, problem):
    def stop(store):
        raise problem

    with monkeypatch.context() as patch:
        patch.setattr(guardian.Store, "purge", stop)
        result = public.run("deactivate")
    assert result.exit_code == 1 and MARK not in result.output
    [advice] = re.findall(r"delete them with: hardshell guardian (.+)", result.stderr)
    assert advice == "deactivate --local-only --page-may-be-public"
    assert public.run(*advice.split()).exit_code == 0
    assert stored_files(public) == {}


def test_a_damaged_registration_names_the_recorded_page(public):
    spoil(public, "damaged")
    local = public.run("deactivate", "--local-only")
    assert local.exit_code == 2 and PAGE in local.stderr
    done = public.run("deactivate", "--local-only", "--page-may-be-public")
    assert done.exit_code == 0 and PAGE in done.output and "--node-id web-01" in done.output


def test_a_damaged_registration_without_a_record_is_not_replaced_silently(public):
    spoil(public, "damaged")
    (public.state / "state.json").unlink()
    result = public.activate()
    assert result.exit_code == 0 and "may be PUBLIC" in result.output
    assert "deactivate --node-id <machine name> --key-file -" in result.output


def test_the_first_registration_warns_of_nothing(machine):
    result = machine.activate()
    assert result.exit_code == 0 and "PUBLIC" not in result.output
    assert "--key-file -" not in result.output


def test_unpublish_with_only_an_old_name_does_not_say_that_it_is_gone(public, monkeypatch):
    """Killed after the new key was stored: the record still holds the other contract's name."""
    use_other_key(public)
    real = guardian.Store.save_registration

    def save(store, registration):
        real(store, registration)
        raise Killed

    with monkeypatch.context() as patch:
        patch.setattr(guardian.Store, "save_registration", save)
        with pytest.raises(Killed):
            public.activate("web-01", "--replace")
    result = public.run("unpublish")
    assert result.exit_code == 0, result.output
    assert f"Open these addresses yourself: {PAGE}" in result.output
    assert f"Checked: {PAGE}" not in result.output and public.server.page("my-server")


@pytest.mark.parametrize("name", [{}, {"public_slug": None}, {"public_slug": "Not A Name"}])
def test_published_under_a_name_that_was_not_given_is_not_known(registered, name):
    begin(registered, "unpublished")
    registered.server.answers = [
        httpx.Response(200, json={"status": "alive", "page": "published", **name})
    ]
    assert registered.send().exit_code == 0
    assert registered.saved()["maybe_public"] == ["my-server"]
    assert "Trust page: NOT KNOWN" in registered.run("status").output
    assert registered.run("deactivate", "--local-only").exit_code == 2


@pytest.mark.parametrize("args", [["publish"], ["publish", "--slug", "new-name"]])
@pytest.mark.parametrize("start", ["new", "public", "unpublished", "unknown"])
def test_publish_is_on_record_as_not_known_before_the_request(registered, monkeypatch, args, start):
    begin(registered, start)
    seen = []

    def request(*_):
        seen.append(registered.saved())
        raise Killed

    monkeypatch.setattr(guardian, "_request", request)
    with pytest.raises(Killed):
        registered.run(*args)
    [saved] = seen
    names = ([] if start == "new" else ["my-server"]) + args[2:]
    assert sorted(saved["maybe_public"]) == sorted(names) and saved["unpublished"] is False
    assert registered.saved() == saved


def test_the_first_public_name_is_on_record_before_the_request(registered, monkeypatch):
    assert registered.send().exit_code == 0  # the server said: no page
    assert registered.saved()["maybe_public"] is None
    after_the_server_acted(monkeypatch, Killed())
    with pytest.raises(Killed):
        registered.send("--slug", "my-server")
    assert registered.server.page("my-server") == "alive"
    assert registered.saved()["maybe_public"] == ["my-server"]


@pytest.mark.parametrize(
    ("problem", "code", "text"),
    [
        (KeyboardInterrupt(), 1, "the command was interrupted"),
        (RuntimeError(MARK), 1, "unexpected failure (RuntimeError)"),
        (LOST, 1, "cannot reach the server"),
    ],
)
@pytest.mark.parametrize("command", [["publish"], ["send", "--slug", "my-server"]])
def test_breaking_off_a_publication_says_what_to_do(
    registered, monkeypatch, command, problem, code, text
):
    begin(registered, "unpublished" if command == ["publish"] else "new")
    with monkeypatch.context() as patch:
        after_the_server_acted(patch, problem)
        result = run_command(registered, command)
    assert result.exit_code == code
    assert f"NOT CONFIRMED: {text}" in result.stderr
    assert f"The trust page {PAGE} may be PUBLIC now." in result.stderr
    assert "To check, open the address" in result.stderr and "unpublish" in result.stderr
    assert MARK not in result.output
    status = registered.run("status").output
    assert f"Trust page: NOT KNOWN. The trust page {PAGE} may be PUBLIC now." in status


@pytest.mark.parametrize(
    "answer",
    [
        httpx.Response(500, json={"error": "license_expired"}),
        httpx.Response(429, json={"error": "rate_limited"}),
        httpx.Response(302, headers={"location": "https://example.com"}),
        httpx.Response(400, json={"error": MARK}),
        httpx.Response(200, json={"status": "published"}),
    ],
)
def test_an_unclear_answer_is_not_a_refusal(registered, answer):
    begin(registered, "unpublished")
    registered.server.answers = [answer]
    result = registered.run("publish")
    assert result.exit_code != 0 and "may be PUBLIC now" in result.stderr
    assert registered.saved()["maybe_public"] == ["my-server"]


def test_a_clear_refusal_changes_nothing(registered):
    begin(registered, "unpublished")
    before = stored_files(registered)
    registered.server.cancelled = True
    result = registered.run("publish", "--slug", "new-name")
    assert result.exit_code == 2 and "PUBLIC" not in result.stderr
    assert stored_files(registered) == before


def test_a_refusal_does_not_settle_an_earlier_lost_answer(registered):
    begin(registered, "unknown")
    before = stored_files(registered)
    registered.server.cancelled = True
    result = registered.run("publish", "--slug", "new-name")
    assert result.exit_code == 2 and f"{PAGE} may be PUBLIC now" in result.stderr
    assert "new-name" not in result.stderr
    assert stored_files(registered) == before
    assert registered.server.page("my-server") == "alive"


def failing_save(monkeypatch, number, problem):
    """The save with this number (from 1) fails."""
    calls, real = itertools.count(1), guardian.Store.save_state

    def save(store, state):
        if next(calls) == number:
            raise problem
        real(store, state)

    monkeypatch.setattr(guardian.Store, "save_state", save)


FULL = guardian.GuardianError("cannot write", guardian.EXIT_RETRY)


@pytest.mark.parametrize("command", [["publish"], ["send", "--slug", "my-server"]])
@pytest.mark.parametrize("problem", [FULL, KeyboardInterrupt(), RuntimeError(MARK)])
def test_what_cannot_be_noted_is_not_sent(registered, monkeypatch, command, problem):
    begin(registered, "unpublished" if command == ["publish"] else "new")
    before = stored_files(registered)
    with monkeypatch.context() as patch:
        failing_save(patch, 1, problem)
        result = run_command(registered, command)
    assert result.exit_code == 1
    assert "NOT DONE: " in result.stderr and "Nothing was sent." in result.stderr
    assert MARK not in result.output
    assert registered.server.requests == [] and stored_files(registered) == before


@pytest.mark.parametrize("problem", [FULL, KeyboardInterrupt(), RuntimeError(MARK)])
def test_published_but_not_noted_stays_not_known(registered, monkeypatch, problem):
    begin(registered, "unpublished")
    with monkeypatch.context() as patch:
        failing_save(patch, 2, problem)
        result = registered.run("publish")
    assert result.exit_code == 1
    assert "the server allowed the page, so it may be PUBLIC now, but" in result.stderr
    assert MARK not in result.output
    assert registered.saved()["maybe_public"] == ["my-server"]
    assert_nothing_is_claimed_or_lost(registered, "b")


def test_a_refusal_that_cannot_be_noted_stays_not_known(registered, monkeypatch):
    begin(registered, "unpublished")
    registered.server.cancelled = True
    failing_save(monkeypatch, 2, FULL)
    assert registered.run("publish").exit_code == 2
    assert registered.saved()["maybe_public"] == ["my-server"]


def test_waiting_for_the_first_send_without_a_name_is_not_known(registered):
    assert registered.run("publish").exit_code == 0
    assert registered.saved()["maybe_public"] == []
    status = registered.run("status").output
    assert "Trust page: NOT KNOWN. A trust page may be PUBLIC now; its public name" in status


@pytest.mark.parametrize(
    ("old", "known"),
    [
        ({"slug": "my-server", "last_success": START}, "public"),
        ({"slug": "my-server", "last_success": START, "unpublished": False}, "public"),
        ({"slug": "my-server", "last_success": START, "unpublished": True}, "not known"),
        ({"slug": None, "last_success": START, "unpublished": False}, "not known"),
        ({"slug": None, "last_success": None}, "not known"),
        ({"slug": "my-server", "unpublished": True, "maybe_public": "x"}, "not known"),
        ({"slug": "my-server", "unpublished": "x", "maybe_public": None}, "not known"),
        ({"slug": "NOT A NAME", "unpublished": True, "maybe_public": None}, "not known"),
        ({"slug": None, "maybe_public": [MARK, 1, "my-server"]}, "not known"),
    ],
)
def test_state_files_of_earlier_versions_and_damaged_ones(public, old, known):
    """A version before this one could write "unpublished" although the page was public."""
    path = public.state / "state.json"
    path.write_text(json.dumps({"node_id": "web-01"} | old))
    status = public.run("status")
    assert status.exit_code == 0 and MARK not in status.output
    shown = f"Trust page: {PAGE} (as of" if known == "public" else "Trust page: NOT KNOWN."
    assert shown in status.output
    assert_nothing_is_claimed_or_lost(public)
    assert public.send().exit_code == 0
    assert f"Trust page: {PAGE} (as of" in public.run("status").output


def test_local_only_after_the_server_confirmed_needs_no_extra_option(public):
    assert public.run("unpublish").exit_code == 0
    result = public.run("deactivate", "--local-only")
    assert result.exit_code == 0 and list(public.state.iterdir()) == []
    assert "as of the server's last answer there was no public trust page" in result.output
    assert "PUBLIC" not in result.output


@pytest.mark.parametrize("start", ["new", "public", "unknown"])
def test_local_only_says_how_to_go_on(registered, start):
    begin(registered, start)
    result = registered.run("deactivate", "--local-only")
    assert result.exit_code == 2
    assert "NOT DONE: nothing was deleted." in result.stderr
    assert (PAGE in result.stderr) is (start != "new")
    assert "--local-only --page-may-be-public" in result.stderr
    done = registered.local_only()
    assert done.exit_code == 0 and "STILL PUBLIC" in done.output
    assert list(registered.state.iterdir()) == []


def test_a_damaged_registration_is_not_deleted_silently(public):
    (public.state / "registration.json").write_text(MARK)
    before = stored_files(public)
    result = public.run("deactivate", "--local-only")
    assert result.exit_code == 2 and MARK not in result.output
    assert stored_files(public) == before


@pytest.mark.parametrize(
    "extra",
    [
        ["--page-may-be-public"],
        ["--local-only", "--node-id", "web-01"],
        ["--local-only", "--key-file", "-"],
    ],
)
def test_options_that_do_not_go_together(public, extra):
    before = stored_files(public)
    assert public.run("deactivate", *extra, stdin=KEY).exit_code == 2
    assert stored_files(public) == before and public.server.requests == []


def test_the_record_stays_as_long_as_the_key(public, monkeypatch):
    """The key could not be deleted: what is known about the page must not go before it."""
    real = os.unlink

    def unlink(name, **kwargs):
        if name == "registration.json":
            raise OSError(1, "no")
        real(name, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(guardian.os, "unlink", unlink)
        result = public.run("deactivate")
    assert result.exit_code == 2 and "registration.json could not be deleted" in result.stderr
    assert set(stored_files(public)) == {"registration.json", "state.json"}
    assert "Trust page: unpublished" in public.run("status").output
    assert public.run("deactivate", "--local-only").exit_code == 0


@pytest.mark.parametrize("start", ["new", "public", "unknown"])
def test_another_registration_is_not_replaced_while_its_page_may_be_public(registered, start):
    begin(registered, start)
    before = stored_files(registered)
    result = registered.activate("web-02")
    assert result.exit_code == 2
    assert "NOT DONE: nothing was sent or changed." in result.stderr
    assert "of web-01" in result.stderr and "--replace" in result.stderr
    assert stored_files(registered) == before and registered.server.requests == []
    result = registered.activate("web-02", "--replace")
    assert result.exit_code == 0 and "deactivate --node-id web-01 --key-file -" in result.output


def test_another_key_is_not_stored_over_the_one_of_a_public_page(public):
    before = stored_files(public)
    public.key_file.write_text(OTHER_KEY + "\n")
    assert public.activate().exit_code == 2
    assert stored_files(public) == before and public.server.requests == []


def test_the_record_of_another_key_does_not_say_unpublished(public, monkeypatch):
    """Under the other licence the machine of the same name may have a public page."""
    assert public.run("unpublish").exit_code == 0
    use_other_key(public)
    with monkeypatch.context() as patch:
        real = guardian.Store.save_registration

        def save(store, registration):
            assert public.saved()["maybe_public"] is not None  # noted before the key changes
            real(store, registration)

        patch.setattr(guardian.Store, "save_registration", save)
        result = public.activate()
    assert result.exit_code == 0, result.output
    assert "Trust page: NOT KNOWN" in public.run("status").output
    assert public.run("deactivate", "--local-only").exit_code == 2


def test_a_page_that_can_still_be_opened_is_not_called_unpublished(public):
    public.server.cached_pages = 99
    result = public.run("unpublish")
    assert result.exit_code == 1 and "can STILL be opened" in result.stderr
    assert "Trust page: NOT KNOWN" in public.run("status").output
    assert public.run("deactivate", "--local-only").exit_code == 2


def test_deactivate_lists_every_address_it_may_have_had(registered, monkeypatch):
    begin(registered, "unpublished")
    with monkeypatch.context() as patch:
        after_the_server_acted(patch, LOST)
        registered.run("publish", "--slug", "new-name")
    result = registered.run("deactivate")
    assert result.exit_code == 0, result.output
    assert PAGE in result.output and "/trust/new-name" in result.output
    assert "Open these addresses yourself" in result.output
    assert public_names(registered.server) == []


def test_send_does_not_change_a_name_while_it_is_not_known(registered):
    begin(registered, "unknown")
    result = registered.send("--slug", "new-name")
    assert result.exit_code == 0
    [body] = registered.server.bodies(guardian.HEARTBEAT_PATH)
    assert "public_slug" not in body
    assert registered.saved()["slug"] == "my-server"


def test_names_that_may_be_public_do_not_grow_without_end(registered, monkeypatch):
    begin(registered, "public")
    after_the_server_acted(monkeypatch, LOST)
    for number in range(guardian.MAX_NAMES + 3):
        registered.run("publish", "--slug", f"name-{number}")
    names = registered.saved()["maybe_public"]
    assert len(names) == guardian.MAX_NAMES and names[0] == f"name-{number}"
