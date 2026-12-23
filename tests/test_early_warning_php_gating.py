"""PHP probe is gated on image metadata before any docker exec (AOI-70)."""

import json
import subprocess

import pytest
from pydantic import ValidationError

from hardshell.config import EarlyWarningConfig, _parse_toml
from hardshell.early_warning import build_report, collect_inventory

DIGEST = {
    "coolify": "sha256:" + "1" * 64,
    "freshrss": "sha256:" + "2" * 64,
    "dify-api": "sha256:" + "3" * 64,
    "coolify-db": "sha256:" + "4" * 64,
    "php-app": "sha256:" + "5" * 64,
    "legacy-php": "sha256:" + "6" * 64,
    "bare-apache": "sha256:" + "7" * 64,
}
REF = {
    "coolify": "coollabsio/coolify:4.7.10",
    "freshrss": "freshrss/freshrss:edge",
    "dify-api": "langgenius/dify-api:latest",
    "coolify-db": "postgres:15-alpine",
    "php-app": "local/app:1",
    "legacy-php": "local/legacy:1",
    "bare-apache": "httpd:2.4",
}
# Fixture image ``Config`` blobs shaped like `docker image inspect` on the VPS.
IMAGE_CONFIG = {
    "coolify": {
        "Env": ["PATH=/bin", "PHP_INI_DIR=/usr/local/etc/php", "PHP_VERSION=8.4.28", "APP_KEY=x"],
        "Entrypoint": ["docker-php-serversideup-entrypoint"],
        "Labels": {"org.opencontainers.image.base.name": "serversideup/php:8.4-fpm-nginx"},
    },
    "freshrss": {
        "Env": ["PATH=/bin", "TZ=UTC", "CRON_MIN="],
        "Entrypoint": ["./Docker/entrypoint.sh"],
        "Cmd": ["/bin/bash", "-c", ". /etc/apache2/envvars && exec apache2 -D FOREGROUND"],
    },
    "dify-api": {"Env": ["PATH=/bin", "PYTHON_VERSION=3.12.7"], "Entrypoint": ["/entrypoint.sh"]},
    "coolify-db": {
        "Env": ["PG_VERSION=15.10"],
        "Entrypoint": ["docker-entrypoint.sh"],
        "Cmd": ["postgres"],
    },
    "php-app": {"Env": ["PATH=/bin"], "Cmd": ["php-fpm"]},
    "legacy-php": {"Env": ["PATH=/bin"], "Cmd": ["php", "artisan", "serve"]},
    "bare-apache": {"Env": ["HTTPD_VERSION=2.4.62"], "Cmd": ["httpd-foreground"]},
}
PHP_ON_PATH = {"freshrss": "8.4.27", "php-app": "8.3.14"}


@pytest.fixture
def docker(monkeypatch):
    """Read-only docker fake; records every exec and image inspect."""
    calls = {"exec": [], "image_inspect": []}
    broken_inspect: set[str] = set()

    def check_output(cmd, **_kw):
        if cmd[:3] == ["docker", "image", "history"]:
            return ""
        if cmd[:2] == ["docker", "ps"]:
            return "".join(f"{n}\t{REF[n]}\t\n" for n in calls["names"])
        if cmd[:3] == ["docker", "image", "inspect"]:
            assert cmd[3:5] == ["--format", "{{json .Config}}"], cmd
            name = next(n for n, d in DIGEST.items() if d == cmd[-1])
            calls["image_inspect"].append(name)
            if name in broken_inspect:
                raise subprocess.CalledProcessError(1, cmd)
            return json.dumps(IMAGE_CONFIG[name]) + "\n"
        assert cmd[:2] == ["docker", "inspect"], cmd
        fmt, name = cmd[cmd.index("--format") + 1], cmd[-1]
        if "Config.Image" in fmt:
            return REF[name] + "\n"
        if "Config.Labels" in fmt:
            return "{}\n"
        if "NetworkSettings.Ports" in fmt:
            return "{}\n"
        return DIGEST[name] + "\n"

    def run(cmd, **_kw):
        assert cmd[:2] == ["docker", "exec"], cmd
        name, binary = cmd[2], cmd[3]
        calls["exec"].append((name, binary))
        if binary == "php" and name in PHP_ON_PATH:
            return subprocess.CompletedProcess(cmd, 0, PHP_ON_PATH[name] + "\n", "")
        return subprocess.CompletedProcess(cmd, 127, "", "executable file not found")

    monkeypatch.setattr(subprocess, "check_output", check_output)
    monkeypatch.setattr(subprocess, "run", run)
    calls["broken_inspect"] = broken_inspect
    return calls


def inventory(docker, names, **kw):
    docker["names"] = names
    return collect_inventory(budget_seconds=10.0, max_workers=1, **kw)


def php_execs(docker):
    return sorted(name for name, binary in docker["exec"] if binary == "php")


def test_non_php_images_produce_no_gap_and_no_php_exec(docker):
    inv = inventory(docker, ["dify-api", "coolify-db"])
    assert inv["assets"] == []
    assert inv["gaps"] == []
    assert php_execs(docker) == []
    assert sorted(docker["image_inspect"]) == ["coolify-db", "dify-api"]


def test_php_version_env_gives_version_without_exec(docker):
    inv = inventory(docker, ["coolify"])
    (asset,) = inv["assets"]
    assert asset["product"] == "php"
    assert asset["version"] == "8.4.28"
    assert asset["version_source"] == "image_env"
    assert asset["image_digest"] == DIGEST["coolify"]
    assert asset["image_ref"] == REF["coolify"]
    # The label of the image names nginx, and `nginx -v` did not answer in this container.
    assert [(g["asset_id"], g["reason"]) for g in inv["gaps"]] == [
        ("coolify", "nginx_runtime_unverified")
    ]
    assert php_execs(docker) == []
    assert "APP_KEY" not in json.dumps(inv)


def test_entrypoint_or_cmd_php_signal_is_exec_probed(docker):
    inv = inventory(docker, ["php-app", "legacy-php"])
    assert [(a["asset_id"], a["version"], a["version_source"]) for a in inv["assets"]] == [
        ("php-app", "8.3.14", "exec")
    ]
    # Strong signal but php did not answer: a real coverage gap, with its evidence.
    assert inv["gaps"] == [
        {"asset_id": "legacy-php", "reason": "php_runtime_unverified", "php_signals": ["cmd"]}
    ]
    assert php_execs(docker) == ["legacy-php", "php-app"]


def test_apache_hint_probes_quietly(docker):
    inv = inventory(docker, ["freshrss", "bare-apache"])
    assert [(a["asset_id"], a["version"]) for a in inv["assets"]] == [("freshrss", "8.4.27")]
    assert inv["gaps"] == []  # apache without php is not a gap
    assert php_execs(docker) == ["bare-apache", "freshrss"]


def test_unreadable_image_metadata_falls_back_to_probe_with_gap(docker):
    docker["broken_inspect"].add("dify-api")
    inv = inventory(docker, ["dify-api"])
    assert inv["gaps"] == [
        {
            "asset_id": "dify-api",
            "reason": "php_runtime_unverified",
            "php_signals": ["image_metadata_unavailable"],
        }
    ]


def test_exclusion_skips_the_probe_and_is_a_gap(docker):
    policy = EarlyWarningConfig(
        php_probe_exclude=[
            {"container": "legacy-*", "reason": "php CLI removed; covered by trivy-image"},
            {"image": "coollabsio/*", "reason": "tracked by coolify upgrade playbook"},
        ]
    ).php_policy()
    inv = inventory(docker, ["legacy-php", "coolify", "php-app"], php_policy=policy)
    assert [a["asset_id"] for a in inv["assets"]] == ["php-app"]
    assert [g for g in inv["gaps"] if g["reason"] == "php_runtime_unverified"] == [
        {"asset_id": name, "reason": "php_runtime_unverified", "excluded": True}
        for name in ("legacy-php", "coolify")
    ]
    assert php_execs(docker) == ["php-app"]
    assert inv["php_probe_excluded"] == [
        {
            "asset_id": "legacy-php",
            "image_ref": REF["legacy-php"],
            "reason": "php CLI removed; covered by trivy-image",
        },
        {
            "asset_id": "coolify",
            "image_ref": REF["coolify"],
            "reason": "tracked by coolify upgrade playbook",
        },
    ]
    report = build_report({"observed_at": None, "advisories": []}, inv)
    assert len(report["php_probe_excluded"]) == 2


def test_include_rule_forces_probe_and_gap(docker):
    policy = EarlyWarningConfig(
        php_probe_include=[{"container": "dify-api", "reason": "embedded php plugin"}]
    ).php_policy()
    inv = inventory(docker, ["dify-api"], php_policy=policy)
    assert inv["gaps"] == [
        {
            "asset_id": "dify-api",
            "reason": "php_runtime_unverified",
            "php_signals": ["config:php_probe_include"],
        }
    ]


def test_config_parses_early_warning_rules(tmp_path):
    path = tmp_path / "hardshell.toml"
    path.write_text(
        '[scan]\nscanners = ["system"]\n\n'
        "[[early_warning.php_probe_exclude]]\n"
        'container = "dify-*"\nreason = "python image"\n'
    )
    cfg = _parse_toml(path)
    assert cfg.early_warning.php_policy() == {
        "exclude": [{"container": "dify-*", "image": None, "reason": "python image"}],
        "include": [],
    }


@pytest.mark.parametrize(
    "rule",
    [{"container": "x"}, {"container": "x", "reason": ""}, {"reason": "no selector"}],
)
def test_rule_requires_reason_and_selector(rule):
    with pytest.raises(ValidationError):
        EarlyWarningConfig(php_probe_exclude=[rule])


def test_example_config_rules_are_valid():
    from pathlib import Path

    cfg = _parse_toml(Path(__file__).resolve().parents[1] / "hardshell.toml.example")
    assert all(r.reason for r in cfg.early_warning.php_probe_exclude)


def test_invalid_watch_config_is_a_blocking_gap(tmp_path):
    from hardshell.cli import _watch_php_policy
    from hardshell.early_warning import blocking_coverage_gaps

    bad = tmp_path / "bad.toml"
    bad.write_text("[[early_warning.php_probe_exclude]]\ncontainer = 'x'\n")
    policy, gap = _watch_php_policy(bad)
    assert policy is None
    assert blocking_coverage_gaps([gap]) == [{"reason": "early_warning_config_invalid"}]
