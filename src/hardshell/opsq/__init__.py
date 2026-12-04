"""Root-side ops request queue (docs/ops/ops-request-queue.md).

``orca-control`` cannot sudo (``NoNewPrivileges``), so every routine Tier-1 root
operation used to wait for a human. This package is the narrow door that replaces
the wait: the bot drops a small JSON request into a write-only spool, a hardened
root oneshot (``hardshell-opsd``) validates it against a fixed verb allowlist and
runs the matching fixed command. Nothing outside the pre-approved Tier-1 verbs can
be expressed, and the whole queue is shipped disabled.

- :mod:`hardshell.opsq.verbs`    the allowlist, argument enums and request validation
- :mod:`hardshell.opsq.runner`   the root runner (claim, owner checks, STOP, rate limit)
- :mod:`hardshell.opsq.client`   what ``hardshell ops request|result`` do (no root)
- :mod:`hardshell.opsq.hardening` read-only post-install checks (``--verify``)
"""
