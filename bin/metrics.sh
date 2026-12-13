#!/usr/bin/env bash
set -euo pipefail

# Usage: metrics.sh <report.json> [daily|weekly] [<previous report.json>]
# With a third argument (an empty one means "no previous report"), the delta against the
# previous report of the same mode is pushed too (hardshell_new_findings and friends). It is
# read from reports/delta/<report>.delta.json, which is created with `hardshell delta` when
# missing or older than the report ($HARDSHELL_BIN, default `hardshell` on PATH).
JSON_FILE="$1"
MODE="${2:-daily}"
PUSHGATEWAY="${HARDSHELL_PUSHGATEWAY_URL:-http://localhost:9091}"
WITH_DELTA=0
PREV_REPORT=""
if [[ $# -ge 3 ]]; then
  WITH_DELTA=1
  PREV_REPORT="$3"
fi

if [[ ! -f "$JSON_FILE" ]]; then exit 1; fi

CRITICAL=$(jq '.summary.critical' "$JSON_FILE")
HIGH=$(jq '.summary.high' "$JSON_FILE")
MEDIUM=$(jq '.summary.medium' "$JSON_FILE")
LOW=$(jq '.summary.low' "$JSON_FILE")
INFO=$(jq '.summary.info' "$JSON_FILE")
TOTAL=$(jq '.summary.total' "$JSON_FILE")

# EPSS/KEV enrichment (if available)
EPSS_HIGH=$(jq -r '[.findings[] | select((.epss_score // 0) >= 0.7)] | length' "$JSON_FILE" 2>/dev/null || echo 0)
EPSS_ELEVATED=$(jq -r '[.findings[] | select((.epss_score // 0) >= 0.1)] | length' "$JSON_FILE" 2>/dev/null || echo 0)
KEV_COUNT=$(jq -r '[.findings[] | select(.in_cisa_kev == true)] | length' "$JSON_FILE" 2>/dev/null || echo 0)

# Status フラグ: 0=OK, 1=NG
if [[ "$CRITICAL" -gt 0 || "$HIGH" -gt 0 ]]; then
  STATUS=1
else
  STATUS=0
fi

# Every scanner that ran gets a series (0 when it found nothing), so e.g.
# hardshell_scanner_findings_total{scanner="trivy-image"} exists after a clean run.
SCANNER_METRICS=$(jq -r '
  ([.findings[].scanner] | group_by(.) | map({ key: .[0], value: length }) | from_entries) as $c
  | ((.scanners_used // []) + ($c | keys) | unique)[]
  | "hardshell_scanner_findings_total{scanner=\"\(.)\"} \($c[.] // 0)"
' "$JSON_FILE")

# trivy-image coverage (images scanned / skipped on timeout or budget / failed)
IMAGE_METRICS=$(jq -r '
  (.scanner_evidence["trivy-image"] // {}) as $e
  | select($e | has("images_total"))
  | "hardshell_trivy_image_images{state=\"total\"} \($e.images_total)",
    "hardshell_trivy_image_images{state=\"scanned\"} \($e.images_scanned)",
    "hardshell_trivy_image_images{state=\"skipped\"} \($e.images_skipped)",
    "hardshell_trivy_image_images{state=\"failed\"} \($e.images_failed)"
' "$JSON_FILE" 2>/dev/null || true)

# 1 when the scanner finished ok, 0 for failed / unavailable / anything else. A failed scanner
# leaves its coverage out of the report (status=partial), so HardshellScannerFailed keys on this.
SCANNER_OK_METRICS=$(jq -r '
  (.scanner_status // {}) | to_entries[]
  | ((.value | if type == "object" then .status else . end) == "ok") as $ok
  | "hardshell_scanner_ok{scanner=\"\(.key)\"} \(if $ok then 1 else 0 end)"
' "$JSON_FILE" 2>/dev/null || true)

# Delta against the previous report (fingerprints include the location root, see
# src/hardshell/delta.py). A delta file that does not name this report and this previous
# report is ignored, and then the baseline counts as missing: HardshellNewCriticalFindings
# stays quiet and HardshellDeltaBaselineMissing fires instead.
DELTA_METRICS=""
if [[ "$WITH_DELTA" -eq 1 ]]; then
  DELTA_FILE="$(dirname "$JSON_FILE")/delta/$(basename "$JSON_FILE" .json).delta.json"
  delta_metrics() {
    jq -r --arg cur "$(basename "$JSON_FILE")" --arg prev "${PREV_REPORT:+$(basename "$PREV_REPORT")}" '
      select(.schema == "hardshell-delta/v1" and .current_report == $cur
             and (.prev_report // "") == $prev)
      | (if .baseline_ok == true then 1 else 0 end) as $ok
      | "hardshell_delta_baseline_ok \($ok)",
        (.counts.new | to_entries[] | "hardshell_new_findings{severity=\"\(.key)\"} \(.value)"),
        (.counts.resolved | to_entries[] | "hardshell_resolved_findings{severity=\"\(.key)\"} \(.value)"),
        "hardshell_new_kev_findings \(.counts.new_kev)",
        (.counts.new_clusters | to_entries[] | "hardshell_new_clusters{severity=\"\(.key)\"} \(.value)")
    ' "$DELTA_FILE" 2>/dev/null || true
  }
  # Reuse a delta file written for this report and this previous report; otherwise make it.
  if [[ -s "$DELTA_FILE" && ! "$DELTA_FILE" -ot "$JSON_FILE" ]]; then
    DELTA_METRICS=$(delta_metrics)
  fi
  if [[ -z "$DELTA_METRICS" ]]; then
    # Read the file back only if this run wrote it: after a failed regeneration the old file
    # (e.g. from before a same-day rescan) would still name this report and look valid.
    if "${HARDSHELL_BIN:-hardshell}" delta "$JSON_FILE" ${PREV_REPORT:+--prev "$PREV_REPORT"} \
         -o "$DELTA_FILE" >/dev/null 2>&1; then
      DELTA_METRICS=$(delta_metrics)
    else
      echo "WARN: hardshell delta failed; pushing baseline_ok=0" >&2
    fi
  fi
  if [[ -z "$DELTA_METRICS" ]]; then
    DELTA_METRICS="hardshell_delta_baseline_ok 0"
    for sev in critical high medium low info; do
      DELTA_METRICS+=$'\n'"hardshell_new_findings{severity=\"$sev\"} 0"
      DELTA_METRICS+=$'\n'"hardshell_resolved_findings{severity=\"$sev\"} 0"
      DELTA_METRICS+=$'\n'"hardshell_new_clusters{severity=\"$sev\"} 0"
    done
    DELTA_METRICS+=$'\n'"hardshell_new_kev_findings 0"
  fi
fi

SCAN_TS=$(jq -r '.timestamp' "$JSON_FILE" | xargs -I{} date -d {} +%s 2>/dev/null || date +%s)

# `hardshell watch` restores a lost scan series (src/hardshell/scan_restore.py) while holding
# this lock on the report directory, so it cannot overwrite this newer push with older values.
# The lock never blocks a push for good.
if command -v flock >/dev/null 2>&1; then
  exec 9<"$(dirname "$JSON_FILE")"
  flock -w 30 9 || echo "WARN: metrics lock busy; pushing anyway" >&2
fi

{
  # Status
  echo "# HELP hardshell_status 0=OK, 1=Critical/High found"
  echo "# TYPE hardshell_status gauge"
  echo "hardshell_status $STATUS"

  # Total findings
  echo "# HELP hardshell_findings_sum Total number of findings"
  echo "# TYPE hardshell_findings_sum gauge"
  echo "hardshell_findings_sum $TOTAL"

  # Findings by severity
  echo "# HELP hardshell_findings_total Findings by severity"
  echo "# TYPE hardshell_findings_total gauge"
  echo "hardshell_findings_total{severity=\"critical\"} $CRITICAL"
  echo "hardshell_findings_total{severity=\"high\"} $HIGH"
  echo "hardshell_findings_total{severity=\"medium\"} $MEDIUM"
  echo "hardshell_findings_total{severity=\"low\"} $LOW"
  echo "hardshell_findings_total{severity=\"info\"} $INFO"

  # CTI enrichment metrics
  echo "# HELP hardshell_epss_high_count Findings with EPSS >= 0.7"
  echo "# TYPE hardshell_epss_high_count gauge"
  echo "hardshell_epss_high_count $EPSS_HIGH"

  echo "# HELP hardshell_epss_elevated_count Findings with EPSS >= 0.1"
  echo "# TYPE hardshell_epss_elevated_count gauge"
  echo "hardshell_epss_elevated_count $EPSS_ELEVATED"

  echo "# HELP hardshell_kev_count Findings in CISA KEV"
  echo "# TYPE hardshell_kev_count gauge"
  echo "hardshell_kev_count $KEV_COUNT"

  # Scanner breakdown
  echo "# HELP hardshell_scanner_findings_total Findings by scanner"
  echo "# TYPE hardshell_scanner_findings_total gauge"
  echo "$SCANNER_METRICS"

  if [[ -n "$SCANNER_OK_METRICS" ]]; then
    echo "# HELP hardshell_scanner_ok 1 if the scanner finished ok in the latest run, 0 if it failed"
    echo "# TYPE hardshell_scanner_ok gauge"
    echo "$SCANNER_OK_METRICS"
  fi

  if [[ -n "$IMAGE_METRICS" ]]; then
    echo "# HELP hardshell_trivy_image_images Running-container images by trivy-image scan state"
    echo "# TYPE hardshell_trivy_image_images gauge"
    echo "$IMAGE_METRICS"
  fi

  if [[ -n "$DELTA_METRICS" ]]; then
    # One TYPE line per family, then the samples (grep keeps each family together).
    echo "# HELP hardshell_delta_baseline_ok 1 if the previous report of this mode was read and complete"
    echo "# TYPE hardshell_delta_baseline_ok gauge"
    grep '^hardshell_delta_baseline_ok ' <<<"$DELTA_METRICS" || true
    echo "# HELP hardshell_new_findings Finding fingerprints not in the previous report"
    echo "# TYPE hardshell_new_findings gauge"
    grep '^hardshell_new_findings{' <<<"$DELTA_METRICS" || true
    echo "# HELP hardshell_resolved_findings Finding fingerprints of the previous report that are gone"
    echo "# TYPE hardshell_resolved_findings gauge"
    grep '^hardshell_resolved_findings{' <<<"$DELTA_METRICS" || true
    echo "# HELP hardshell_new_kev_findings Findings in CISA KEV now that were not in KEV before"
    echo "# TYPE hardshell_new_kev_findings gauge"
    grep '^hardshell_new_kev_findings ' <<<"$DELTA_METRICS" || true
    echo "# HELP hardshell_new_clusters Remediation clusters (location roots) not in the previous report"
    echo "# TYPE hardshell_new_clusters gauge"
    grep '^hardshell_new_clusters{' <<<"$DELTA_METRICS" || true
  fi

  # Scan timestamp
  echo "# HELP hardshell_scan_timestamp Unix timestamp of last scan"
  echo "# TYPE hardshell_scan_timestamp gauge"
  echo "hardshell_scan_timestamp $SCAN_TS"
} | curl -s --data-binary @- "$PUSHGATEWAY/metrics/job/hardshell/mode/$MODE"
