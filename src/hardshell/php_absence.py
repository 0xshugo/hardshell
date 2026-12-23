"""Proof that a server has no PHP: every file it can run was looked at.

Early warning needs the news of php.net only when there is a PHP. "No PHP was seen" is no
proof: probes look at running containers, and at PATH. Here the names of all files are read, on
the host (which holds the images and stopped containers of Docker) and in every other mount
namespace that a process uses. Whatever cannot be read makes the answer "not proven".

Not covered: PHP under another name, inside another program, an archive or a virtual disk.
"""

from __future__ import annotations

import os
import re
import stat
import subprocess
import time
from pathlib import Path
from typing import NamedTuple

from hardshell import early_warning

# Coverage gaps that say nothing about PHP. Any other gap leaves the absence unproven.
UNRELATED_GAPS = frozenset(
    {
        "coolify_recreate_image_unverified",
        "coolify_recreate_reverts_nginx",
        "early_warning_config_invalid",
        "embedded_nginx_unverified",
        "nginx_runtime_unverified",
    }
)

# File systems made by the kernel (or by lxcfs), which hold no installed files.
KERNEL_FS = frozenset(
    "binfmt_misc bpf cgroup cgroup2 configfs debugfs devpts efivarfs fuse.lxcfs fusectl "
    "hugetlbfs mqueue nfsd nsfs proc pstore rpc_pipefs securityfs selinuxfs sysfs tracefs".split()
)
# File systems that are read. Any other type (network, FUSE, new ones) leaves it unproven.
LOCAL_FS = frozenset(
    "btrfs devtmpfs erofs exfat ext2 ext3 ext4 f2fs iso9660 overlay ramfs squashfs tmpfs vfat "
    "xfs zfs".split()
)

PHP_LIBRARY = re.compile(r"php[^/]*\.so(?:\.|$)", re.I)  # libphp, mod_php, uwsgi and unit plugins
PHP_SETTINGS = re.compile(r"php[^/]*\.ini", re.I)
PHP_LINK = re.compile(r"(?:ls|franken)?php(?:dbg)?[\d.]*(?:-(?:fpm|cgi|cli)[\d.]*)?", re.I)
PHP_PROGRAM = re.compile(r"(?:(?:ls|franken)?php|swoole-cli)", re.I)
# Small scripts of bpfcc-tools, which Ubuntu 24.04 servers have from the start. They watch a PHP
# and hold none. A PHP takes megabytes, so one under these names is still found.
PHP_TRACER = re.compile(r"php(?:calls|flow|stat)-bpfcc")
PHP_TRACER_MAX_BYTES = 4096

CONTAINERD_LAYERS = "io.containerd.snapshotter.v1.overlayfs"


class _NotProvenError(Exception):
    """PHP was found, or something could not be looked at."""


class _Mount(NamedTuple):
    number: str
    parent: str
    source: tuple[str, str]  # the file system, and the directory in it that is mounted
    point: str
    type: str


def php_is_absent(inventory: dict, budget_seconds: float = 120.0) -> bool:
    """Whether this server was shown to have no PHP. Any doubt is ``False``.

    ``inventory`` is the live result of :func:`hardshell.early_warning.collect_inventory`.
    """
    try:
        _prove(inventory, time.monotonic() + budget_seconds)
    except Exception:
        return False
    return True


def _prove(inventory: dict, deadline: float) -> None:
    if inventory["php_probe_excluded"]:
        raise _NotProvenError("a container was left out of the PHP probe")
    if any(asset["product"] == "php" for asset in inventory["assets"]):
        raise _NotProvenError("PHP is running")
    if any(gap["reason"] not in UNRELATED_GAPS for gap in inventory["gaps"]):
        raise _NotProvenError("the inventory has a gap")
    if any(marker.exists() for marker in early_warning.CONTAINER_MARKERS):
        raise _NotProvenError("this is a container, not the server")

    proc = early_warning.HOST_PROC
    seen: set[tuple[int, int]] = set()
    walked: set[tuple] = set()
    sources: set[tuple[str, str]] = set()
    # The host first, so that the larger part of the containers is already seen.
    _walk_view(proc / "1", seen, sources, deadline)
    walked.add(_view(proc / "1"))
    _check_image_store(proc / "1" / "root")

    pids = sorted((p for p in proc.iterdir() if p.name.isdigit()), key=lambda p: int(p.name))
    for pid in pids:
        try:
            view = _view(pid)
        except (FileNotFoundError, ProcessLookupError):
            continue  # the process ended meanwhile
        if view not in walked:
            _walk_view(pid, seen, sources, deadline)
            walked.add(view)

    # Asked last: a container that started meanwhile has a view that was not walked.
    shown = _docker("ps", "--no-trunc", "--format", "{{.ID}}").split()
    owners = {}
    for pid in proc.iterdir():
        if not pid.name.isdigit():
            continue
        try:
            for container in shown:
                if early_warning._in_probed_container(pid, [container]):
                    owners.setdefault(container, set()).add(_view(pid))
        except (FileNotFoundError, ProcessLookupError):
            continue
    for container in shown:
        if not owners.get(container) or not owners[container] <= walked:
            raise _NotProvenError("a running container was not looked at")


def _docker(*arguments: str) -> str:
    return subprocess.check_output(["docker", *arguments], text=True, timeout=15)


def _check_image_store(root: Path) -> None:
    """Docker must keep its images as plain directories on the host, which were walked."""
    driver, _, data = _docker("info", "--format", "{{.Driver}}\t{{.DockerRootDir}}").partition("\t")
    data = data.strip()
    if not data.startswith("/"):
        raise _NotProvenError("unknown Docker directory")
    if driver == "overlay2":
        stores = [f"{data}/overlay2"]
    elif driver == "overlayfs":
        stores = [
            f"/var/lib/containerd/{CONTAINERD_LAYERS}",
            f"{data}/containerd/daemon/{CONTAINERD_LAYERS}",
        ]
    else:
        raise _NotProvenError("unknown image store")
    if not any(os.path.isdir(f"{root}{store}") for store in stores):
        raise _NotProvenError("the image store is not on this host")


def _view(pid: Path) -> tuple:
    """What tells apart the file trees that processes see: mount namespace and root directory."""
    root = os.stat(pid / "root")
    return os.readlink(pid / "ns" / "mnt"), root.st_dev, root.st_ino


def _mounts(pid: Path) -> list[_Mount]:
    mounts = []
    for line in os.fsdecode((pid / "mountinfo").read_bytes()).splitlines():
        before, separator, after = line.partition(" - ")
        fields = before.split(" ")
        if not separator or len(fields) < 6:
            raise _NotProvenError("unreadable mount table")
        point = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), fields[4])
        source = fields[2], fields[3]
        mounts.append(_Mount(fields[0], fields[1], source, point, after.split(" ")[0]))
    return mounts


def _is_visible(mount: _Mount, mounts: list[_Mount]) -> bool:
    """Whether its path leads to this mount, and not to one that covers it or a parent."""
    parents = {other.number: other.parent for other in mounts}
    chain, number = set(), mount.number
    while number in parents and number not in chain:
        chain.add(number)
        number = parents[number]
    return all(
        other.number in chain
        for other in mounts
        if f"{mount.point}/".startswith(f"{other.point.rstrip('/')}/")
    )


def _walk_view(pid: Path, seen: set, sources: set, deadline: float) -> None:
    view = _view(pid)
    table = _mounts(pid)
    mounts: dict[str, set[str]] = {}
    for mount in table:
        mounts.setdefault(mount.point, set()).add(mount.type)
    root = str(pid / "root")
    points = {root if point == "/" else root + point for point in mounts}
    starts = [root]  # also when a process was confined to a directory that is no mount point
    for point, types in mounts.items():
        if types <= KERNEL_FS:
            continue
        if types == {"autofs"} | (types & KERNEL_FS) and point.startswith("/proc/"):
            continue  # systemd mounts binfmt_misc on demand
        if not types <= KERNEL_FS | LOCAL_FS:
            raise _NotProvenError("a file system that is not read")
        if point != "/":
            starts.append(root + point)
    if "/" in mounts and not mounts["/"] & LOCAL_FS:
        raise _NotProvenError("the root is not a file system that is read")
    for start in starts:
        # The root of a process is a link of the kernel, so only that one is followed.
        try:
            status = os.stat(start) if start == root else os.lstat(start)
        except FileNotFoundError:
            # Services with ProtectHome have an empty directory over /run/user, while their mount
            # table still lists what is below. That is fine only for files read elsewhere.
            if all(m.source in sources for m in table if root + m.point == start):
                continue
            raise
        if stat.S_ISDIR(status.st_mode):
            _walk(start, status, points, seen, deadline)
        elif _is_php(os.path.basename(start), status):
            raise _NotProvenError("PHP was found")
    # When the process ended during the walk, its files merely looked gone.
    if _view(pid) != view:
        raise _NotProvenError("the view changed")
    sources.update(m.source for m in table if m.type in LOCAL_FS and _is_visible(m, table))


def _walk(start: str, status: os.stat_result, points: set, seen: set, deadline: float) -> None:
    # What a mount covers here may be visible in another view (a bind mount without its
    # submounts), so the directories that lead to a mount are read again there.
    leading = {point[:i] for point in points for i, char in enumerate(point) if char == "/"}
    pending = [(start, (status.st_dev, status.st_ino))]
    while pending:
        directory, key = pending.pop()
        if key in seen:
            continue
        if time.monotonic() > deadline:
            raise _NotProvenError("out of time")
        try:
            entries = os.scandir(directory)
        except FileNotFoundError:
            if directory == start:
                raise
            continue  # deleted meanwhile
        with entries:
            for entry in entries:
                is_directory = entry.is_dir(follow_symlinks=False)
                if not is_directory and "php" not in (name := entry.name.lower()):
                    if not name.startswith("swoole-cli"):
                        continue
                if is_directory and entry.path in points:
                    continue  # walked, or left out, as a mount of its own
                try:
                    found = entry.stat(follow_symlinks=False)
                except FileNotFoundError:
                    continue
                if is_directory:
                    pending.append((entry.path, (found.st_dev, found.st_ino)))
                elif _is_php(entry.name, found):
                    raise _NotProvenError("PHP was found")
        if directory not in leading:
            seen.add(key)


def _is_php(name: str, status: os.stat_result) -> bool:
    mode = status.st_mode
    if stat.S_ISLNK(mode):
        return bool(PHP_LINK.fullmatch(name) or PHP_LIBRARY.search(name))
    if not stat.S_ISREG(mode):
        return False
    if PHP_LIBRARY.search(name) or PHP_SETTINGS.match(name):
        return True
    if PHP_TRACER.fullmatch(name) and status.st_size <= PHP_TRACER_MAX_BYTES:
        return False
    return bool(mode & 0o111 and PHP_PROGRAM.match(name))
