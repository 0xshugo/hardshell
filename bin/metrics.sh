#!/usr/bin/env bash
set -euo pipefail

JSON_FILE="$1"
MODE="${2:-daily}"
PUSHGATEWAY="${HARDSHELL_PUSHGATEWAY_URL:-http://localhost:9091}"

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

  # Scan timestamp
  echo "# HELP hardshell_scan_timestamp Unix timestamp of last scan"
  echo "# TYPE hardshell_scan_timestamp gauge"
  echo "hardshell_scan_timestamp $SCAN_TS"
} | curl -s --data-binary @- "$PUSHGATEWAY/metrics/job/hardshell/mode/$MODE"
