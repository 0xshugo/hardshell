"""HardShell event core: alerts in, approved remediation through opsd, follow-ups, notices.

See docs/ops/event-core.md. Runs as ``orca-control`` from ``hardshell-events.timer``; it never
runs anything as root itself (remediation is a request to the ops queue).
"""
