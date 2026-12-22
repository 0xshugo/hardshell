"""Export the runtime dependencies of hardshell from uv.lock as hash-pinned requirements.

Used by operations/opsd/opsd-install-wheel.sh (the install-wheel verb) as root, from the
root-owned export of the commit being installed, with the executor venv's interpreter
(``python -I``). The host has no uv, so this does what
``uv export --frozen --no-dev --no-emit-project --only-binary`` would, for one interpreter:

* starts at the editable root package (``hardshell``) and follows ``dependencies`` (never
  ``optional-dependencies`` such as ``dev``, unless a dependency asks for an extra);
* evaluates each dependency ``marker`` for the interpreter running this script, which is
  the venv the wheel goes into;
* prints ``name==version`` with ``--hash=sha256:`` for every *wheel* in the lock (no sdist:
  pip runs with ``--only-binary=:all:``, so nothing is built from source as root).

It never resolves anything: a package that is missing, comes from a non-registry source,
is locked at two versions without a version on the dependency, or has no wheel stops the
export (exit 1), and with it the install.

Usage: python -I uv-lock-export.py UV_LOCK [ROOT_PACKAGE]
"""

from __future__ import annotations

import re
import sys
import tomllib

try:  # the executor venv has pip, which vendors packaging
    from pip._vendor.packaging.markers import Marker
except ImportError:  # pragma: no cover - a venv without pip
    from packaging.markers import Marker  # type: ignore[no-redef]

_NAME = re.compile(r"^[a-z0-9]([a-z0-9._-]*[a-z0-9])?$")
_VERSION = re.compile(r"^[A-Za-z0-9.+!_-]{1,64}$")
_HASH = re.compile(r"^sha256:[0-9a-f]{64}$")


class ExportError(RuntimeError):
    pass


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def export(lock: dict, root: str = "hardshell") -> list[str]:
    packages: dict[str, list[dict]] = {}
    for pkg in lock.get("package", []):
        packages.setdefault(_norm(pkg["name"]), []).append(pkg)

    def find(name: str, version: str | None) -> dict:
        found = [p for p in packages.get(_norm(name), []) if version in (None, p["version"])]
        if len(found) != 1:
            raise ExportError(f"{name}: {len(found)} locked candidates")
        return found[0]

    top = find(root, None)
    if "editable" not in top.get("source", {}) and "virtual" not in top.get("source", {}):
        raise ExportError(f"{root}: not the project itself")
    selected: dict[str, dict] = {}
    queue: list[tuple[dict, str | None]] = [(top, None)]
    seen: set[tuple[str, str, str | None]] = set()
    while queue:
        pkg, extra = queue.pop()
        key = (_norm(pkg["name"]), pkg["version"], extra)
        if key in seen:
            continue
        seen.add(key)
        deps = pkg.get("dependencies", []) if extra is None else []
        if extra is not None:
            deps = pkg.get("optional-dependencies", {}).get(extra)
            if deps is None:
                raise ExportError(f"{pkg['name']}: no extra {extra}")
        for dep in deps:
            marker = dep.get("marker")
            if marker and not Marker(marker).evaluate():
                continue
            child = find(dep["name"], dep.get("version"))
            if child is not top:
                selected[_norm(child["name"])] = child
            queue.append((child, None))
            for wanted in dep.get("extra", []):
                queue.append((child, wanted))

    lines: list[str] = []
    for name in sorted(selected):
        pkg = selected[name]
        if "registry" not in pkg.get("source", {}):
            raise ExportError(f"{name}: not from a registry")
        if not _NAME.match(name) or not _VERSION.match(pkg["version"]):
            raise ExportError(f"{name}: unexpected name or version")
        hashes = sorted({w.get("hash", "") for w in pkg.get("wheels", [])})
        if not hashes or not all(_HASH.match(h) for h in hashes):
            raise ExportError(f"{name}: no wheel with a sha256 in the lock")
        pins = " ".join(f"--hash={h}" for h in hashes)
        lines.append(f"{name}=={pkg['version']} {pins}")
    return lines


def main(argv: list[str]) -> int:
    if len(argv) not in (2, 3):
        print(__doc__.strip().splitlines()[-1], file=sys.stderr)
        return 64
    try:
        with open(argv[1], "rb") as handle:
            lock = tomllib.load(handle)
        lines = export(lock, *(argv[2:] or ["hardshell"]))
    except (OSError, ValueError, KeyError, TypeError, ExportError) as exc:
        print(f"uv-lock-export: {exc}", file=sys.stderr)
        return 1
    print("# generated from uv.lock by operations/opsd/uv-lock-export.py; do not edit")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
