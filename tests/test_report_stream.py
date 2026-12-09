"""The watch run streams the weekly report: same result as json.loads, in bounded memory."""

import json
import tracemalloc

import pytest

from hardshell import report_stream
from hardshell.cli import _latest_image_scan
from hardshell.early_warning import build_report, image_scan_evidence
from hardshell.models import Finding, ScanResult, Severity
from hardshell.report_stream import read_report
from hardshell.reporters.json_report import render_json
from tests.test_early_warning import NOW, nginx_intel
from tests.test_early_warning_distro_nginx import (
    CVE,
    OTHER,
    POSTIZ,
    SEEN_LONG_AGO,
    official_asset,
    postiz_asset,
    report,
    trivy_finding,
    weekly,
)

NAME = "weekly-2026-12-06.json"
VALUES = {
    "timestamp": "2026-12-05T22:45:42Z",
    "findings": [
        {"id": "a", "title": '日本語 😀 "quoted" \\ ] } , :\n', "n": [1.5e10, -2.25e-3, 0]},
        1234567890,
        -1.5,
        "bare",
        True,
        None,
        [],
        {},
    ],
    "number": 6.022e23,
    "flags": [True, False, None, float("inf")],
}


def load(path, **kwargs):
    header, items = read_report(path, list, list.append, **kwargs)
    return header if header is None or "findings" in header else {**header, "findings": items}


@pytest.mark.parametrize("indent", [None, 2])
def test_every_chunk_size_decodes_what_json_loads_does(tmp_path, indent):
    path = tmp_path / NAME
    text = json.dumps(VALUES, indent=indent, ensure_ascii=False) + "\n"
    path.write_text(text, encoding="utf-8")
    for chunk_chars in range(1, len(text) + 2):
        assert load(path, chunk_chars=chunk_chars) == json.loads(text), chunk_chars


@pytest.mark.parametrize(
    "text",
    [
        "{}",
        ' { "findings" : [ ] } ',
        '{"findings": null, "a": 1}',
        '{"findings": {"x": 1}}',
        '{"findings": [1], "findings": [2]}',
        '{"findings": [1], "findings": 5}',
        '{"a": 1e5}',
    ],
)
def test_unusual_documents_match_json_loads(tmp_path, text):
    path = tmp_path / NAME
    path.write_text(text)
    expected = json.loads(text)
    expected.setdefault("findings", [])
    for chunk_chars in (1, 3, 1024):
        assert load(path, chunk_chars=chunk_chars) == expected


@pytest.mark.parametrize(
    "text",
    [
        "",
        "{",
        '{"findings": [1,]}',
        '{"findings": [1 2]}',
        '{"findings": [{"a": 1}',
        '{"a": 1,}',
        '{"a" 1}',
        "{1: 2}",
        '{"a": 1.}',
        '{"a": 1} x',
        '{"a": 1}{}',
        "﻿{}",
    ],
)
def test_malformed_report_is_rejected_like_json_loads(tmp_path, text):
    path = tmp_path / NAME
    path.write_text(text, encoding="utf-8")
    with pytest.raises(ValueError):
        json.loads(text)
    for chunk_chars in (1, 1024):
        with pytest.raises(ValueError):
            load(path, chunk_chars=chunk_chars)
    assert _latest_image_scan(tmp_path) is None


def test_truncated_report_gives_no_evidence(tmp_path):
    text = json.dumps(weekly([trivy_finding(POSTIZ, CVE)]), indent=2)
    path = tmp_path / NAME
    for end in range(len(text)):
        path.write_text(text[:end])
        assert _latest_image_scan(tmp_path) is None, end


def test_non_object_report_gives_no_evidence(tmp_path):
    (tmp_path / NAME).write_text("[1, 2]")
    assert _latest_image_scan(tmp_path) is None


def test_runaway_value_is_given_up_on(tmp_path, monkeypatch):
    monkeypatch.setattr(report_stream, "MAX_VALUE_CHARS", 100)
    path = tmp_path / NAME
    path.write_text('{"findings": [{"a": !' + " " * 1000 + "}]}")
    with pytest.raises(ValueError, match="too_large_or_malformed"):
        load(path, chunk_chars=16)


def scan_result(findings, status="ok"):
    return ScanResult(
        hostname="host",
        findings=[Finding(**{**f, "severity": Severity(f["severity"])}) for f in findings],
        scanner_status={"trivy-image": status},
        scanner_evidence={"trivy-image": {"scanned_image_ids": [POSTIZ]}},
    )


@pytest.mark.parametrize("status", ["ok", "failed"])
def test_published_report_is_unchanged(tmp_path, status):
    """A report as `scan -f json` writes it: streamed and loaded whole judge the same."""
    findings = [
        trivy_finding(POSTIZ, CVE, fixed="1.22.1-9+deb12u11"),
        trivy_finding(POSTIZ, CVE, package="nginx-common"),
        trivy_finding(POSTIZ, "CVE-2009-3555"),
        trivy_finding(OTHER, "CVE-2009-3555", package="libssl3"),
        trivy_finding(OTHER, CVE, target_type="python-pkg"),
        {**trivy_finding(OTHER, CVE), "scanner": "trivy"},
        {**trivy_finding("not-a-digest", CVE), "title": "日本語"},
    ]
    path = tmp_path / NAME
    path.write_text(render_json(scan_result(findings, status)), encoding="utf-8")

    whole = image_scan_evidence(json.loads(path.read_text(encoding="utf-8")), source=NAME)
    streamed = _latest_image_scan(tmp_path)
    assert streamed == whole
    assert (streamed is None) == (status == "failed")

    assets = [postiz_asset(), postiz_asset(asset_id="other", image_digest=OTHER), official_asset()]
    published = report(assets, streamed, SEEN_LONG_AGO)
    assert published == report(assets, whole, SEEN_LONG_AGO)
    if status == "ok":
        statuses = {(c["asset_id"], c["advisory_id"]): c["status"] for c in published["cases"]}
        assert statuses[("postiz", CVE)] == "potentially_affected"
        assert statuses[("other", CVE)] == "not_affected"
    else:
        assert published == build_report(
            nginx_intel(), {"assets": assets, "gaps": []}, NOW, advisory_first_seen=SEEN_LONG_AGO
        )


def test_memory_does_not_grow_with_the_report(tmp_path):
    # Mostly non-nginx findings with non-Latin-1 text, which is what made the whole-file
    # read cost several times the file size.
    findings = [
        {**trivy_finding(POSTIZ, f"CVE-2000-{n}", package="libc6"), "description": "’" * 1500}
        for n in range(6000)
    ]
    path = tmp_path / NAME
    path.write_text(json.dumps(weekly(findings), indent=2, ensure_ascii=False), encoding="utf-8")
    size = path.stat().st_size
    assert size > 15 * 1024 * 1024

    tracemalloc.start()
    try:
        scan = _latest_image_scan(tmp_path)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert scan["scanned_image_ids"] == {POSTIZ}
    assert peak < 2 * 1024 * 1024 < size / 5
