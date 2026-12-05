"""Tests for operations/hardshell-ops (vendored /usr/local/sbin/hardshell-ops).

sync-hardshell must leave tracked files at their git modes (0755/0644) and no
group/other-writable directories, even when the caller's umask is 0002 (the
pam_umask default for ``sudo -u``), because opsd rejects such executables.
"""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "operations" / "hardshell-ops"

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")


def _git(cwd: Path, *args: str) -> str:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "t",
        "GIT_AUTHOR_EMAIL": "t@example.invalid",
        "GIT_COMMITTER_NAME": "t",
        "GIT_COMMITTER_EMAIL": "t@example.invalid",
    }
    return subprocess.run(
        ["git", "-C", str(cwd), *args],
        check=True,
        capture_output=True,
        text=True,
        env=env,
    ).stdout


def _umask_0002(fn):
    def wrapper(*args, **kwargs):
        old = os.umask(0o002)
        try:
            return fn(*args, **kwargs)
        finally:
            os.umask(old)

    return wrapper


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    @_umask_0002
    def build() -> Path:
        origin = tmp_path / "origin.git"
        subprocess.run(
            ["git", "init", "-q", "--bare", "-b", "main", str(origin)],
            check=True,
        )
        seed = tmp_path / "seed"
        subprocess.run(["git", "clone", "-q", str(origin), str(seed)], check=True)
        _git(seed, "checkout", "-q", "-b", "main")
        (seed / "bin").mkdir()
        (seed / "bin" / "run.sh").write_text("#!/bin/sh\necho hi\n")
        (seed / "bin" / "run.sh").chmod(0o775)
        (seed / "README").write_text("x\n")
        _git(seed, "add", "-A")
        _git(seed, "commit", "-q", "-m", "init")
        _git(seed, "push", "-q", "origin", "main")

        work = tmp_path / "work"
        subprocess.run(["git", "clone", "-q", str(origin), str(work)], check=True)

        (seed / "ops" / "monitoring").mkdir(parents=True)
        new = seed / "ops" / "monitoring" / "apply.sh"
        new.write_text("#!/bin/sh\nexit 0\n")
        new.chmod(0o775)
        (seed / "ops" / "monitoring" / "rules.yml").write_text("groups: []\n")
        (seed / "README").write_text("y\n")
        _git(seed, "add", "-A")
        _git(seed, "commit", "-q", "-m", "next")
        _git(seed, "push", "-q", "origin", "main")
        return work

    return build()


def _run_sync(
    repo: Path, tmp_path: Path, *, restart_ok: bool = True
) -> subprocess.CompletedProcess[str]:
    restart = "return 0" if restart_ok else 'case "$1" in restart) return 1;; *) return 0;; esac'
    script = f"""
set -euo pipefail
source "$1"
HARDSHELL_DIR="$2"
LOG_FILE="$3"
STOP_ROOT="$3.stop-root"
STOP_USER="$3.stop-user"
as_repo_user() {{ "$@"; }}
systemctl() {{ {restart}; }}
umask 0002
cmd_sync_hardshell
"""
    return subprocess.run(
        ["bash", "-c", script, "bash", str(SCRIPT), str(repo), str(tmp_path / "audit.log")],
        capture_output=True,
        text=True,
        env={**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_COMMITTER_NAME": "t"},
    )


def _assert_clean_modes(repo: Path) -> None:
    tracked = _git(repo, "ls-files", "-s").splitlines()
    assert tracked
    for line in tracked:
        meta, path = line.split("\t", 1)
        mode = meta.split()[0]
        st = (repo / path).stat()
        expected = 0o755 if mode == "100755" else 0o644
        assert stat.S_IMODE(st.st_mode) == expected, (path, oct(st.st_mode))
        parent = (repo / path).parent
        while parent != repo:
            assert not parent.stat().st_mode & 0o022, parent
            parent = parent.parent
    assert not repo.stat().st_mode & 0o022, repo


def test_sync_normalizes_modes_under_umask_0002(repo: Path, tmp_path: Path) -> None:
    # Simulate a tree already damaged by an earlier umask 0002 sync.
    (repo / "bin" / "run.sh").chmod(0o775)
    (repo / "README").chmod(0o664)
    (repo / "bin").chmod(0o775)
    repo.chmod(0o775)

    result = _run_sync(repo, tmp_path)

    assert result.returncode == 0, result.stderr
    assert "SYNC_HARDSHELL_OK" in result.stdout
    assert (repo / "ops" / "monitoring" / "apply.sh").exists()
    _assert_clean_modes(repo)
    assert "OK main@" in (tmp_path / "audit.log").read_text()


def test_rollback_still_normalizes_modes(repo: Path, tmp_path: Path) -> None:
    old_head = _git(repo, "rev-parse", "HEAD").strip()
    (repo / "bin" / "run.sh").chmod(0o775)

    result = _run_sync(repo, tmp_path, restart_ok=False)

    assert result.returncode == 4
    assert "rolled back" in result.stderr
    assert _git(repo, "rev-parse", "HEAD").strip() == old_head
    _assert_clean_modes(repo)


def test_noop_when_already_current(repo: Path, tmp_path: Path) -> None:
    assert _run_sync(repo, tmp_path).returncode == 0
    # An up-to-date checkout left with 0775/0664 modes must still be repaired.
    (repo / "bin" / "run.sh").chmod(0o775)
    (repo / "README").chmod(0o664)
    (repo / "bin").chmod(0o775)
    repo.chmod(0o775)
    result = _run_sync(repo, tmp_path)
    assert result.returncode == 0
    assert "SYNC_HARDSHELL_NOOP" in result.stdout
    _assert_clean_modes(repo)


def test_sourcing_has_no_side_effects(tmp_path: Path) -> None:
    result = subprocess.run(
        ["bash", "-c", 'source "$1"; declare -F cmd_sync_hardshell main', "bash", str(SCRIPT)],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.split() == ["cmd_sync_hardshell", "main"]


def test_script_is_tracked_executable() -> None:
    out = _git(ROOT, "ls-files", "-s", "operations/hardshell-ops")
    if not out:
        pytest.skip("operations/hardshell-ops not yet staged")
    assert out.split()[0] == "100755"


@pytest.mark.skipif(shutil.which("shellcheck") is None, reason="shellcheck not installed")
def test_shellcheck() -> None:
    result = subprocess.run(["shellcheck", str(SCRIPT)], capture_output=True, text=True)
    assert result.returncode == 0, result.stdout
