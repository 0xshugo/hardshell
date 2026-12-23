"""Trivy container-image scanner.

Scans the images of *running* containers. The host ``trivy rootfs`` scan skips
``/var/lib/docker``, so without this scanner no container image is CVE-scanned.

Everything is read-only:

* containers/images are listed with ``docker ps`` / ``docker container inspect`` /
  ``docker image inspect`` (argument lists, no shell);
* trivy reads images from the local Docker daemon only (``--image-src docker``),
  so it never pulls from a registry;
* images are de-duplicated by image ID and scanned with bounded parallelism, a
  per-image timeout and an overall budget. Timeouts and failures become coverage
  notes in the scanner evidence instead of aborting the whole scan.
"""

from __future__ import annotations

import asyncio
import json
import shutil
import time
from dataclasses import dataclass, field

from hardshell.config import ScanConfig
from hardshell.models import Finding
from hardshell.scanners.trivy import (
    cache_args,
    failure_evidence,
    load_report,
    os_packages_gap,
    result_findings,
    settings_gap,
)

DOCKER_TIMEOUT_SECONDS = 60
# Kept small: one tail per failed image lands in the report.
IMAGE_STDERR_TAIL_BYTES = 512
MAX_RECORDED_FAILURES = 20


@dataclass
class RunningImage:
    image_id: str
    ref: str  # what trivy is pointed at: a tag or digest of this exact image ID, else the ID
    display_ref: str  # human-friendly name for findings
    containers: list[str] = field(default_factory=list)


async def _run(cmd: list[str], timeout: float) -> tuple[int | None, bytes, bytes]:
    """Run an argv list (no shell). Returns (returncode, stdout, stderr); rc None = timeout."""
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout)
    except TimeoutError:
        proc.kill()
        try:
            stdout, stderr = await asyncio.wait_for(proc.communicate(), 10)
        except TimeoutError:
            stdout, stderr = b"", b""
        return None, stdout or b"", stderr or b""
    return proc.returncode, stdout or b"", stderr or b""


def _short(image_id: str) -> str:
    return image_id.removeprefix("sha256:")[:12]


def build_inventory(container_lines: str, image_lines: str) -> list[RunningImage]:
    """Join container → image-ID lines with image-ID → refs lines, de-duplicated by ID.

    ``container_lines``: ``<image id>\\t<container name>\\t<config image>`` per line
    (``docker container inspect --format``).
    ``image_lines``: ``<image id>\\t<RepoTags json>\\t<RepoDigests json>`` per line
    (``docker image inspect --format``).
    """
    images: dict[str, RunningImage] = {}
    config_refs: dict[str, str] = {}
    for line in container_lines.splitlines():
        parts = line.split("\t")
        if len(parts) < 2 or not parts[0].startswith("sha256:"):
            continue
        image_id, name = parts[0], parts[1].lstrip("/")
        config_ref = parts[2] if len(parts) > 2 else ""
        img = images.setdefault(image_id, RunningImage(image_id, image_id, image_id))
        if name and name not in img.containers:
            img.containers.append(name)
        if config_ref:
            config_refs.setdefault(image_id, config_ref)

    refs: dict[str, tuple[list[str], list[str]]] = {}
    for line in image_lines.splitlines():
        parts = line.split("\t")
        if len(parts) < 3:
            continue
        try:
            tags = json.loads(parts[1]) or []
            digests = json.loads(parts[2]) or []
        except json.JSONDecodeError:
            continue
        refs[parts[0]] = (
            [t for t in tags if isinstance(t, str)],
            [d for d in digests if isinstance(d, str)],
        )

    for image_id, img in images.items():
        tags, digests = refs.get(image_id, ([], []))
        # Tags/digests listed by `docker image inspect <id>` resolve to this exact ID.
        img.ref = (tags or digests or [image_id])[0]
        if tags:
            img.display_ref = tags[0]
        else:
            # Untagged (tag moved after the container started): keep the original
            # name for humans, the ID makes it unambiguous.
            base = config_refs.get(image_id) or (digests[0] if digests else "")
            img.display_ref = f"{base}@{_short(image_id)}" if base else _short(image_id)
        img.containers.sort()
    return sorted(images.values(), key=lambda i: i.display_ref)


class TrivyImageScanner:
    name = "trivy-image"

    def __init__(self) -> None:
        self.evidence: dict[str, object] | None = None

    @staticmethod
    def is_available() -> bool:
        return shutil.which("trivy") is not None and shutil.which("docker") is not None

    @staticmethod
    def _build_cmd(ref: str, timeout_seconds: int, cache_dir: str | None = None) -> list[str]:
        return [
            "trivy",
            "image",
            "--quiet",
            "--format",
            "json",
            "--scanners",
            "vuln",
            "--image-src",
            "docker",
            "--timeout",
            f"{max(int(timeout_seconds), 1)}s",
            *cache_args(cache_dir),
            ref,
        ]

    async def _list_images(self) -> tuple[list[RunningImage], int]:
        """The running images, and how many running containers are missing from them."""
        rc, out, err = await _run(
            ["docker", "ps", "--no-trunc", "--format", "{{.ID}}"], DOCKER_TIMEOUT_SECONDS
        )
        if rc != 0:
            self.evidence = failure_evidence("docker_ps_failed", rc, out, err)
            raise RuntimeError("docker_ps_failed")
        container_ids = [c for c in out.decode(errors="replace").split() if c]
        if not container_ids:
            return [], 0

        rc, c_out, err = await _run(
            [
                "docker",
                "container",
                "inspect",
                "--format",
                "{{.Image}}\t{{.Name}}\t{{.Config.Image}}",
                *container_ids,
            ],
            DOCKER_TIMEOUT_SECONDS,
        )
        # A container exiting between `ps` and `inspect` gives rc=1 with the rest printed.
        if rc != 0 and not c_out.strip():
            self.evidence = failure_evidence("docker_inspect_failed", rc, c_out, err)
            raise RuntimeError("docker_inspect_failed")
        container_lines = c_out.decode(errors="replace")

        image_ids = sorted(
            {ln.split("\t", 1)[0] for ln in container_lines.splitlines() if ln.strip()}
        )
        rc, i_out, err = await _run(
            [
                "docker",
                "image",
                "inspect",
                "--format",
                "{{.Id}}\t{{json .RepoTags}}\t{{json .RepoDigests}}",
                *image_ids,
            ],
            DOCKER_TIMEOUT_SECONDS,
        )
        if rc != 0 and not i_out.strip():
            self.evidence = failure_evidence("docker_image_inspect_failed", rc, i_out, err)
            raise RuntimeError("docker_image_inspect_failed")
        images = build_inventory(container_lines, i_out.decode(errors="replace"))
        return images, max(len(container_ids) - sum(len(i.containers) for i in images), 0)

    def _image_findings(self, img: RunningImage, report: dict) -> list[Finding]:
        return result_findings(
            report["Results"],
            self.name,
            affected_suffix=f" ({img.display_ref})",
            metadata={
                "image_ref": img.display_ref,
                "image_id": img.image_id,
                "containers": list(img.containers),
            },
        )

    async def scan(self, config: ScanConfig) -> list[Finding]:
        self.evidence = None
        images, unlisted = await self._list_images()
        settings = settings_gap()

        started = time.monotonic()
        deadline = started + config.trivy_image_budget_seconds
        sem = asyncio.Semaphore(config.trivy_image_parallelism)
        findings: list[Finding] = []
        scanned: list[str] = []
        scanned_ids: list[str] = []
        skipped: list[dict[str, object]] = []
        failures: list[dict[str, object]] = []
        incomplete: list[dict[str, object]] = []

        def note(img: RunningImage, reason: str, extra: dict[str, object] | None = None):
            entry: dict[str, object] = {
                "image_ref": img.display_ref,
                "image_id": img.image_id,
                "reason": reason,
            }
            if extra:
                entry.update(extra)
            if reason in ("timeout", "budget_exhausted"):
                skipped.append(entry)
            else:
                failures.append(entry)

        async def scan_one(img: RunningImage) -> None:
            async with sem:
                remaining = deadline - time.monotonic()
                if remaining < 1:
                    note(img, "budget_exhausted")
                    return
                timeout = min(config.trivy_image_timeout_seconds, remaining)
                cmd = self._build_cmd(img.ref, int(timeout), config.trivy_cache_dir)
                t0 = time.monotonic()
                # Small grace so trivy's own --timeout normally fires first.
                rc, out, err = await _run(cmd, timeout + 15)
                elapsed = round(time.monotonic() - t0, 1)
                if rc is None:
                    note(img, "timeout", {"seconds": elapsed})
                    return
                if rc != 0:
                    ev = failure_evidence("scanner_nonzero", rc, out, err, IMAGE_STDERR_TAIL_BYTES)
                    note(img, "scanner_nonzero", {**ev, "seconds": elapsed})
                    return
                try:
                    report = load_report(out.decode(errors="replace"))
                    found = self._image_findings(img, report)
                except RuntimeError as exc:
                    ev = failure_evidence(str(exc), rc, out, err, IMAGE_STDERR_TAIL_BYTES)
                    note(img, str(exc), {**ev, "seconds": elapsed})
                    return
                findings.extend(found)
                scanned.append(img.display_ref)
                # The findings stay either way, but only proof makes the image a checked one.
                if gap := os_packages_gap(report) or settings:
                    incomplete.append(
                        {"image_ref": img.display_ref, "image_id": img.image_id, "reason": gap}
                    )
                else:
                    scanned_ids.append(img.image_id)

        await asyncio.gather(*(scan_one(img) for img in images))

        if not images and not unlisted:
            coverage = "none"
        elif len(scanned_ids) == len(images) and not unlisted:
            coverage = "complete"
        else:
            coverage = "partial"
        self.evidence = {
            "images_total": len(images),
            "images_scanned": len(scanned),
            "images_skipped": len(skipped),
            "images_failed": len(failures),
            "containers_total": sum(len(i.containers) for i in images),
            "elapsed_seconds": round(time.monotonic() - started, 1),
            "containers_not_listed": unlisted,
            "coverage": coverage,
            # Positive proof the OS packages of an image were checked: early-warning reads
            # "CVE absent for this image" as distro-fixed only for IDs listed here (or with
            # findings), never for those in "incomplete".
            "scanned_image_ids": sorted(scanned_ids),
            "incomplete": incomplete,
            "skipped": skipped,
            "failures": failures[:MAX_RECORDED_FAILURES],
        }
        if images and not scanned:
            # Nothing was actually scanned: zero findings must not read as clean.
            self.evidence["failure"] = "scanner_no_coverage"
            raise RuntimeError("scanner_no_coverage")
        return findings
