"""Search for PHP in every file that this server can run.

"No PHP was seen" is no proof: the probes look at running programs, at the metadata of images and
at PATH. A PHP that cron starts for a minute shows in none of them. Here the names of all files
are read, on the host (which holds the images and stopped containers of Docker) and in every
other mount namespace that a process uses.

- A PHP that was found needs a runtime with a confirmed version, or it is a coverage gap.
- A search that could not be finished is a coverage gap.
- Only a finished search that found nothing proves that the server has no PHP. Early warning
  then needs no news of php.net.

Not covered: PHP under an unrelated name, inside another program, an archive or a virtual disk.
nginx is not searched for: one that does not run at the time of the check stays unseen.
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

PHP_SETTINGS = re.compile(r"php[^/]*\.ini", re.I)
# Links that count even when they lead nowhere. Others with "php" in their name are common.
PHP_LINK = re.compile(r"(?:[^/]*php(?:dbg)?|swoole-cli)[\d.]*(?:-(?:fpm|cgi|cli)[\d.]*)?", re.I)
# What a program that loads libphp, or an extension of PHP, holds. The PHP itself is elsewhere.
PHP_USER = re.compile(rb"libphp")
PHP_USER_OR_EXTENSION = re.compile(rb"libphp|get_module")
# Small scripts of bpfcc-tools, which Ubuntu 24.04 servers have from the start. They watch a PHP
# and hold none. A PHP takes megabytes, so one under these names is still found.
PHP_TRACER = re.compile(r"php(?:calls|flow|stat)-bpfcc")
PHP_TRACER_MAX_BYTES = 4096

STORE = "/"  # images and stopped containers; no container can have this name
CONTAINERD_LAYERS = "io.containerd.snapshotter.v1.overlayfs"
# The files of one layer, below the store of Docker or of containerd.
LAYER = re.compile(r"/(?:[^/]+/diff|snapshots/[^/]+/fs)(?=/)")


class _IncompleteError(Exception):
    """Something could not be looked at."""


class _Mount(NamedTuple):
    number: str
    parent: str
    source: tuple[str, str]  # the file system, and the directory in it that is mounted
    point: str
    type: str


class _Search:
    """What one search has looked at, and what it found that has no confirmed version."""

    def __init__(self, assets: list[dict], deadline: float) -> None:
        self.deadline = deadline
        self.seen: set[tuple[int, int]] = set()  # directories
        self.sources: set[tuple[str, str]] = set()
        self.places: dict[tuple[int, int], str] = {}  # root of a container, or image store
        self.files: dict[tuple, str | None] = {}
        self.found = False
        self.unverified: set[str | None] = set()  # names of containers; None is the host
        self.versions: dict[str, set] = {}
        for asset in assets:
            if asset.get("product") == "php":
                self.versions.setdefault(asset.get("asset_id"), set()).add(asset.get("version"))

    def check_time(self) -> None:
        if time.monotonic() > self.deadline:
            raise _IncompleteError("out of time")

    def add(
        self,
        place: str | None,
        program: tuple[str, os.stat_result] | None,
        library: bool = False,
    ) -> None:
        """Judge a PHP that was found. ``program``: its file, or None for a mere trace of PHP.

        A program needs a runtime of its own version, in the same container. An image or a
        stopped container needs one anywhere, as news about that version is then reported. A
        trace (a script, settings) needs any runtime: by itself it runs nothing.
        """
        self.found = True
        where = None if place == STORE else place
        if where in self.unverified:
            return
        if self.versions:
            held = "" if program is None else self._held_version(*program, library)
            if held == "":
                return
            if place == STORE:
                known = set().union(*self.versions.values())
            else:
                known = self.versions.get(place, set()) if place else set()
            if held in known:
                return
        self.unverified.add(where)

    def add_unread(self, place: str | None) -> None:
        """Report a PHP that could not be looked at, so no runtime speaks for it."""
        self.found = True
        self.unverified.add(None if place == STORE else place)

    def _held_version(self, path: str, expected: os.stat_result, library: bool) -> str | None:
        """The version of PHP in a file; "" when it holds no PHP, None when that is unclear."""
        self.check_time()
        try:
            program = open(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb")
        except FileNotFoundError:
            return ""  # deleted meanwhile
        with program:
            info = os.fstat(program.fileno())
            if not stat.S_ISREG(info.st_mode) or _identity(info) != _identity(expected):
                return None  # replaced since it was found
            key = (info.st_dev, info.st_ino, library)
            if key not in self.files:
                self.files[key] = self._read_version(program, info.st_size, library)
            return self.files[key]

    @staticmethod
    def _read_version(program, size: int, library: bool) -> str | None:
        if program.read(4) != b"\x7fELF":
            return ""  # a script
        if size > early_warning.PROGRAM_MAX_BYTES:
            return None
        search = early_warning._search_program
        versions = search(program, early_warning.PROGRAM_VERSION["php"])
        if versions:
            return versions.pop().decode() if len(versions) == 1 else None
        return "" if search(program, PHP_USER_OR_EXTENSION if library else PHP_USER) else None


def look_for_php(inventory: dict, budget_seconds: float = 120.0) -> tuple[bool, list[dict]]:
    """Whether this server was shown to have no PHP, and the coverage gaps that the search adds.

    ``inventory`` is the live result of :func:`hardshell.early_warning.collect_inventory`.
    """
    assets, inventory_gaps, excluded = (
        inventory.get(part) for part in ("assets", "gaps", "php_probe_excluded")
    )
    search = _Search(assets or [], time.monotonic() + budget_seconds)
    try:
        _search_server(search)
        complete = True
    except Exception:
        complete = False
    places = search.unverified | (set() if complete else {None})
    known = {(gap.get("asset_id"), gap.get("reason")) for gap in inventory_gaps or []}
    gaps = [
        {"asset_id": place or "host", "reason": "php_runtime_unverified", "blocks_status": False}
        for place in sorted(places, key=lambda place: place or "")
        if (place or "host", "php_runtime_unverified") not in known
    ]
    absent = (
        complete
        and not search.found
        and assets is not None
        and all(asset.get("product") == "nginx" for asset in assets)
        and excluded == []
        and inventory_gaps is not None
        and all(gap.get("reason") in UNRELATED_GAPS for gap in inventory_gaps)
    )
    return absent, gaps


def _search_server(search: _Search) -> None:
    if any(marker.exists() for marker in early_warning.CONTAINER_MARKERS):
        raise _IncompleteError("this is a container, not the server")

    proc = early_warning.HOST_PROC
    host_root = _identity(os.stat(proc / "1" / "root"))
    stores = _image_stores(proc / "1" / "root")
    for store in stores:
        search.places[_identity(os.stat(store))] = STORE
    shown = _running_containers()
    for container, view in _container_views(shown):
        root = view[1:]
        if root != host_root:
            search.places[root] = shown[container]

    walked: set[tuple] = set()
    # The host first, so that the larger part of the containers is already seen.
    _walk_view(proc / "1", search)
    walked.add(_view(proc / "1"))
    for pid in _processes():
        try:
            view = _view(pid)
        except (FileNotFoundError, ProcessLookupError):
            continue  # the process ended meanwhile
        if view not in walked:
            _walk_view(pid, search)
            walked.add(view)

    # Asked last: a container that started meanwhile has a view that was not walked.
    shown = _running_containers()
    owners: dict[str, set] = {}
    for container, view in _container_views(shown):
        owners.setdefault(container, set()).add(view)
    for container in shown:
        if not owners.get(container) or not owners[container] <= walked:
            raise _IncompleteError("a running container was not looked at")


def _identity(status: os.stat_result) -> tuple[int, int]:
    return status.st_dev, status.st_ino


def _processes() -> list[Path]:
    pids = (path for path in early_warning.HOST_PROC.iterdir() if path.name.isdigit())
    return sorted(pids, key=lambda path: int(path.name))


def _running_containers() -> dict[str, str]:
    """ID to name. The name is the one that ``docker ps`` shows without ``--no-trunc``."""
    containers = {}
    for line in _docker("ps", "--no-trunc", "--format", "{{.ID}}\t{{.Names}}").splitlines():
        found, _, names = line.partition("\t")
        containers[found] = next((n for n in names.split(",") if "/" not in n), names)
    return containers


def _container_views(shown: dict[str, str]) -> list[tuple[str, tuple]]:
    """What the processes of each container see."""
    views = []
    for pid in _processes():
        try:
            container = early_warning._container_of(pid, list(shown))
            if container is not None:
                views.append((container, _view(pid)))
        except (FileNotFoundError, ProcessLookupError):
            continue  # the process ended meanwhile
    return views


def _docker(*arguments: str) -> str:
    return subprocess.check_output(["docker", *arguments], text=True, timeout=15)


def _image_stores(root: Path) -> list[str]:
    """Docker must keep its images as plain directories on the host, which are walked."""
    driver, _, data = _docker("info", "--format", "{{.Driver}}\t{{.DockerRootDir}}").partition("\t")
    data = data.strip()
    if not data.startswith("/"):
        raise _IncompleteError("unknown Docker directory")
    if driver == "overlay2":
        stores = [f"{data}/overlay2"]
    elif driver == "overlayfs":
        stores = [
            f"/var/lib/containerd/{CONTAINERD_LAYERS}",
            f"{data}/containerd/daemon/{CONTAINERD_LAYERS}",
        ]
    else:
        raise _IncompleteError("unknown image store")
    found = [f"{root}{store}" for store in stores if os.path.isdir(f"{root}{store}")]
    if not found:
        raise _IncompleteError("the image store is not on this host")
    return found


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
            raise _IncompleteError("unreadable mount table")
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


def _walk_view(pid: Path, search: _Search) -> None:
    view = _view(pid)
    owner = search.places.get(view[1:])  # the container, or None for the host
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
            raise _IncompleteError("a file system that is not read")
        if point != "/":
            starts.append(root + point)
    if "/" in mounts and not mounts["/"] & LOCAL_FS:
        raise _IncompleteError("the root is not a file system that is read")
    for start in starts:
        # The root of a process is a link of the kernel, so only that one is followed.
        try:
            status = os.stat(start) if start == root else os.lstat(start)
        except FileNotFoundError:
            # Services with ProtectHome have an empty directory over /run/user, while their mount
            # table still lists what is below. That is fine only for files read elsewhere.
            if all(m.source in search.sources for m in table if root + m.point == start):
                continue
            raise
        if stat.S_ISDIR(status.st_mode):
            _walk(start, status, points, search, owner, root)
        elif early_warning.names_product(os.path.basename(start), "php"):
            _judge(start, status, search, owner, root)
    # When the process ended during the walk, its files merely looked gone.
    if _view(pid) != view:
        raise _IncompleteError("the view changed")
    search.sources.update(m.source for m in table if m.type in LOCAL_FS and _is_visible(m, table))


def _walk(
    start: str, status: os.stat_result, points: set, search: _Search, owner: str | None, root: str
) -> None:
    """Judge all files below ``start``. ``owner`` and ``root``: whose files they are, and what
    an absolute link starts from; both change at the root of a container or the image store."""
    # What a mount covers here may be visible in another view (a bind mount without its
    # submounts), so the directories that lead to a mount are read again there.
    leading = {point[:i] for point in points for i, char in enumerate(point) if char == "/"}
    names_product = early_warning.names_product
    pending = [(start, _identity(status), owner, root)]
    while pending:
        directory, key, owner, root = pending.pop()
        if key in search.seen:
            continue
        if key in search.places:
            owner, root = search.places[key], directory
        search.check_time()
        try:
            entries = os.scandir(directory)
        except FileNotFoundError:
            if directory == start:
                raise
            continue  # deleted meanwhile
        with entries:
            for entry in entries:
                is_directory = entry.is_dir(follow_symlinks=False)
                if not is_directory and not names_product(entry.name, "php"):
                    continue
                if is_directory and entry.path in points:
                    continue  # walked, or left out, as a mount of its own
                try:
                    found = entry.stat(follow_symlinks=False)
                except FileNotFoundError:
                    continue
                if is_directory:
                    pending.append((entry.path, _identity(found), owner, root))
                else:
                    _judge(entry.path, found, search, owner, root)
        if directory not in leading:
            search.seen.add(key)


def _judge(
    path: str, status: os.stat_result, search: _Search, owner: str | None, root: str
) -> None:
    """Report a file with a name of PHP to ``search``, unless it cannot be one."""
    name = os.path.basename(path)
    library = bool(early_warning.PHP_LIBRARY.search(name))
    if stat.S_ISLNK(status.st_mode):
        target = _follow_in_store(path, root) if owner == STORE else _follow(path, root)
        if target is None:
            if library or PHP_LINK.fullmatch(name):
                if owner == STORE:
                    search.add_unread(owner)  # the target may be in another layer
                else:
                    search.add(owner, None)
            return
        path, status = target
        name = os.path.basename(path)
    elif stat.S_ISREG(status.st_mode) and PHP_SETTINGS.match(name):
        search.add(owner, None)
        return
    if not stat.S_ISREG(status.st_mode):
        return
    if PHP_TRACER.fullmatch(name) and status.st_size <= PHP_TRACER_MAX_BYTES:
        return
    if library or status.st_mode & 0o111:
        search.add(owner, (path, status), library)


def _follow(path: str, root: str) -> tuple[str, os.stat_result] | None:
    """The file that a link leads to for a program whose root directory is ``root``."""
    current, steps = root, path[len(root) :].split("/")[::-1]
    status, links = os.lstat(root), 0
    while steps:
        step = steps.pop()
        if step in ("", "."):
            continue
        if step == "..":
            current = current if current == root else os.path.dirname(current)
            continue
        try:
            status = os.lstat(f"{current}/{step}")
            if not stat.S_ISLNK(status.st_mode):
                current = f"{current}/{step}"
                continue
            target = os.readlink(f"{current}/{step}")
        except (FileNotFoundError, NotADirectoryError):
            return None
        links += 1
        if links > 40:
            return None
        if target.startswith("/"):
            current = root
        steps += target.split("/")[::-1]
    try:
        return current, os.stat(current)
    except FileNotFoundError:
        return None


def _follow_in_store(path: str, store: str) -> tuple[str, os.stat_result] | None:
    """The same in one layer of an image, which may lack the target. No link leads out of the
    store, to files of the host that have nothing to do with the image."""
    layer = LAYER.match(path[len(store) :])
    if layer:
        return _follow(path, store + layer[0])
    try:
        if os.readlink(path).startswith("/"):
            return None
        target = os.path.realpath(path, strict=True)
        if not target.startswith(f"{os.path.realpath(store)}/"):
            return None
        return target, os.stat(target)
    except OSError:
        return None
