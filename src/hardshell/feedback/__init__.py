"""Operations-to-product feedback loop (stdlib only).

``redact`` is the only way data from this host leaves it: every exported record is rebuilt
from allowlisted, validated fields, and unknown fields fail closed. The queue generator, the
issue filer and the evidence pack all go through it. Design: owner decision 2026-12-15
(Orca item 115); boundary: docs/autonomous-defense-roadmap.md section 4.
"""
