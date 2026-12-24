"""Read-only rapid advisory-to-runtime matching. Model output never authorizes execution."""

from __future__ import annotations

import fnmatch
import hashlib
import ipaddress
import json
import os
import re
import stat
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import IO, NamedTuple

from hardshell.intel.vendor import VERSION, nginx_version_affected
from hardshell.report_stream import read_report

NGINX_VERSION_LINE = re.compile(r"nginx/(\d+\.\d+\.\d+)", re.I)
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
CONTAINER_NAME = re.compile(r"[A-Za-z0-9_.-]{1,128}")


def _docker_image_id(name: str) -> str:
    return subprocess.check_output(
        ["docker", "inspect", "--format", "{{.Image}}", name], text=True, timeout=10
    ).strip()


def _docker_image_ref(name: str) -> str:
    return subprocess.check_output(
        ["docker", "inspect", "--format", "{{.Config.Image}}", name], text=True, timeout=10
    ).strip()


def _docker_ports(name: str):
    raw = subprocess.check_output(
        ["docker", "inspect", "--format", "{{json .NetworkSettings.Ports}}", name],
        text=True,
        timeout=10,
    ).strip()
    try:
        ports = json.loads(raw) or {}
    except json.JSONDecodeError:
        return None
    return ports if isinstance(ports, dict) else None


def _docker_labels(name: str) -> dict:
    """Container labels only (never Env): used for Coolify / embedded-runtime hints."""
    try:
        raw = subprocess.check_output(
            ["docker", "inspect", "--format", "{{json .Config.Labels}}", name],
            text=True,
            timeout=10,
        ).strip()
        labels = json.loads(raw) or {}
    except (subprocess.SubprocessError, OSError, json.JSONDecodeError):
        return {}
    if not isinstance(labels, dict):
        return {}
    return {str(k): str(v) for k, v in labels.items()}


def _docker_networks(name: str) -> list[str] | None:
    """Names of docker networks the container is attached to (read-only inspect)."""
    try:
        raw = subprocess.check_output(
            ["docker", "inspect", "--format", "{{json .NetworkSettings.Networks}}", name],
            text=True,
            timeout=10,
        ).strip()
        networks = json.loads(raw)
    except (subprocess.SubprocessError, OSError, json.JSONDecodeError):
        return None
    if not isinstance(networks, dict):
        return None
    return sorted(str(k) for k in networks)


CADDY_LABEL = re.compile(r"caddy(_\d+)?(\.|$)")


def _routing_label_kinds(labels: dict) -> list[str]:
    """Reverse-proxy routing label families present on the container (keys only)."""
    kinds = set()
    for key in labels:
        lowered = key.lower()
        if lowered.startswith("traefik."):
            kinds.add("traefik")
        elif CADDY_LABEL.match(lowered):
            kinds.add("caddy")
    return sorted(kinds)


def _proxy_kind(name: str, image_ref: str) -> str | None:
    """Heuristic: traefik / caddy / coolify-proxy from container name or image."""
    image = (image_ref or "").lower().split("/")[-1]
    lowered = (name or "").lower()
    for kind in ("traefik", "caddy"):
        if kind in image or kind in lowered:
            return kind
    if lowered == "coolify-proxy" or lowered.startswith("coolify-proxy"):
        return "coolify-proxy"
    return None


def _running_proxies(rows) -> list[dict]:
    """Reverse proxies among running containers (``docker ps`` rows + network inspect)."""
    proxies = []
    for name, image_ref, _project in rows:
        kind = _proxy_kind(name, image_ref)
        if kind:
            proxies.append({"name": name, "kind": kind, "networks": _docker_networks(name)})
    return proxies


def _published_bindings(ports) -> list[str]:
    out = []
    for key, bindings in sorted((ports or {}).items()):
        for binding in bindings or []:
            host_ip = (binding or {}).get("HostIp") or "0.0.0.0"
            host_port = (binding or {}).get("HostPort") or ""
            if host_port:
                out.append(f"{host_ip}:{host_port}->{key}")
    return out


# Tailscale hands out CGNAT addresses: reachable from the tailnet only, never the internet.
_TAILSCALE_NET = ipaddress.ip_network("100.64.0.0/10")
HTTP_CONTAINER_PORTS = ("80/", "443/")
_EXPOSURE_RANK = {"none": 0, "loopback_only": 1, "private_network": 2, "public": 3}


def _address_class(host_ip: str) -> str:
    """``loopback_only`` / ``private_network`` / ``public`` for one published HostIp.

    A wildcard bind (empty, ``0.0.0.0``, ``::``) listens on every interface, so it is
    public. Loopback, RFC1918/ULA, link-local and Tailscale (100.64.0.0/10) are never
    public. An address that does not parse is treated as public (fail towards urgency).
    """
    try:
        addr = ipaddress.ip_address(host_ip.strip("[]"))
    except ValueError:
        return "public"
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    if addr.is_unspecified:
        return "public"
    if addr.is_loopback:
        return "loopback_only"
    if addr.is_private or addr.is_link_local or addr in _TAILSCALE_NET:
        return "private_network"
    return "public"


def _exposure_class(published: list[str], *, container_ports: tuple[str, ...] | None = None) -> str:
    """none / loopback_only / private_network / public from ``HostIp:HostPort->port`` strings.

    The single source of truth for reachability: ``asset["exposure"]`` (``public`` or
    ``local``) and ``exposure_context["host_bindings"]`` both derive from it. An
    HTTP-speaking asset (nginx) published on a non-loopback global address is public on
    any port; ``container_ports`` limits the check to container ports with those prefixes
    (PHP containers, where only 80/443 are known to speak HTTP).
    """
    worst = "none"
    for item in published:
        spec, _, container = item.partition("->")
        if container_ports is not None and not container.startswith(container_ports):
            continue
        cls = _address_class(spec.rsplit(":", 1)[0])
        if _EXPOSURE_RANK[cls] > _EXPOSURE_RANK[worst]:
            worst = cls
    return worst


def _asset_exposure(
    name: str, ports=None, *, container_ports: tuple[str, ...] | None = None
) -> str:
    """``public`` / ``local`` / ``unknown`` for status decisions (docker ports unreadable)."""
    ports = ports if ports is not None else _docker_ports(name)
    if ports is None:
        return "unknown"
    published = _published_bindings(ports)
    return (
        "public"
        if _exposure_class(published, container_ports=container_ports) == "public"
        else "local"
    )


def _looks_like_nginx(image_ref: str) -> bool:
    ref = (image_ref or "").lower()
    return bool(re.search(r"(^|/)nginx([:]|$)", ref) or "nginx" in ref.split("/")[-1])


def _label_nginx_version(labels: dict) -> str | None:
    """Image-declared nginx version (e.g. coolify ``io.coolify.nginx.version=1.31.9-r1``)."""
    for key, value in sorted(labels.items()):
        if key.lower().endswith("nginx.version"):
            match = VERSION.match(value or "")
            if match:
                return match.group(0)
    return None


def _image_nginx_metadata(image_id: str) -> dict:
    """Read-only ``docker image inspect``: tags and declared nginx version, no exec.

    Official ``nginx:*`` images declare ``NGINX_VERSION`` in their Env; only that key
    is retained, never other Env values.
    """
    meta = {"image_id": image_id, "image_refs": [], "nginx_version": None}
    try:
        raw = subprocess.check_output(
            [
                "docker",
                "image",
                "inspect",
                "--format",
                "{{json .RepoTags}}\t{{json .Config.Labels}}\t{{json .Config.Env}}",
                image_id,
            ],
            text=True,
            timeout=10,
        ).strip()
        tags_raw, labels_raw, env_raw = raw.split("\t", 2)
        tags = json.loads(tags_raw) or []
        labels = json.loads(labels_raw) or {}
        env = json.loads(env_raw) or []
    except (subprocess.SubprocessError, OSError, ValueError):
        return meta
    meta["image_refs"] = [t for t in tags if isinstance(t, str)][:5]
    for item in env if isinstance(env, list) else []:
        if isinstance(item, str) and item.startswith("NGINX_VERSION="):
            value = item.split("=", 1)[1]
            if VERSION.fullmatch(value):
                meta["nginx_version"] = value
    if meta["nginx_version"] is None and isinstance(labels, dict):
        meta["nginx_version"] = _label_nginx_version({str(k): str(v) for k, v in labels.items()})
    return meta


# `apt-get install ... nginx` / `apt install nginx-light` in one shell command of an image
# layer (``docker image history``). `$nginxPackages` (official nginx.org Dockerfile) does
# not match: the package name must stand alone.
APT_INSTALL_NGINX = re.compile(
    r"\bapt(?:-get)?\s+(?:[^&;|]*\s)?install\s[^&;|]*?(?<![\w$/.-])nginx"
    r"(?:-(?:core|full|light|extras))?(?:=\S+)?(?![\w$/.-])"
)
# Debian/Ubuntu package version of nginx: ``1.22.1-9+deb12u10``, ``1.18.0-6ubuntu14.4``.
DPKG_VERSION = re.compile(r"(?:\d+:)?(\d+\.\d+\.\d+)-[0-9A-Za-z.+~]+")
# nginx.org's own .deb packages (``1.31.9-1~bookworm``) are upstream builds, not backports.
NGINX_ORG_DEB = re.compile(r"(?:\d+:)?\d+\.\d+\.\d+-\d+~[a-z]+\d*")
DISTRO_NGINX_PACKAGES = re.compile(r"nginx(?:-(?:common|core|full|light|extras))?|libnginx-mod-.+")
DISTRO_TARGET_TYPES = {"debian", "ubuntu"}
# Distro tracker -> trivy-db lag: an advisory hardshell first saw less than this before the
# trivy-image scan may simply be unknown to that scan's DB, so its absence proves nothing.
DISTRO_DB_LAG = timedelta(days=3)


def distro_package_version(value: str | None, upstream: str | None = None) -> str | None:
    """Debian/Ubuntu dpkg version of nginx, or None (upstream / nginx.org / unknown)."""
    value = (value or "").strip()
    match = DPKG_VERSION.fullmatch(value)
    if not match or NGINX_ORG_DEB.fullmatch(value):
        return None
    if upstream and match.group(1) != upstream:
        return None
    return value


def _image_env_nginx_version(image_id: str) -> str | None:
    """``NGINX_VERSION`` from the image Env (official nginx:* builds and FROM-derivatives)."""
    try:
        raw = subprocess.check_output(
            ["docker", "image", "inspect", "--format", "{{json .Config.Env}}", image_id],
            text=True,
            timeout=10,
        ).strip()
        env = json.loads(raw)
    except (subprocess.SubprocessError, OSError, ValueError):
        return None
    for item in env if isinstance(env, list) else []:
        if isinstance(item, str) and item.startswith("NGINX_VERSION="):
            value = item.split("=", 1)[1]
            if VERSION.fullmatch(value):
                return value
    return None


def _image_history_apt_nginx(image_id: str) -> bool:
    """True when a layer of the image ran ``apt(-get) install ... nginx`` (read-only)."""
    try:
        raw = subprocess.check_output(
            ["docker", "image", "history", "--no-trunc", "--format", "{{.CreatedBy}}", image_id],
            text=True,
            timeout=10,
        )
    except (subprocess.SubprocessError, OSError, ValueError):
        return False
    return any(APT_INSTALL_NGINX.search(line) for line in raw.splitlines())


def _nginx_packaging(image: str, image_ref: str, version: str) -> tuple[str, str]:
    """``(packaging, packaging_evidence)`` from image metadata, not the image name alone.

    official_image: upstream nginx build (image Env ``NGINX_VERSION`` equals ``nginx -v``);
    embedded_distro: nginx installed from the distro archive (apt install in image history),
    so Debian/Ubuntu security backports apply; embedded: nginx of unknown origin inside a
    non-nginx image.
    """
    if _image_env_nginx_version(image) == version:
        return "official_image", "image_env_nginx_version"
    if _image_history_apt_nginx(image):
        return "embedded_distro", "image_history_apt_install"
    if _looks_like_nginx(image_ref):
        return "official_image", "image_name"
    return "embedded", "none"


def _coolify_context(labels: dict, image: str, version: str) -> dict | None:
    """What a Coolify redeploy would bring back, from container labels only.

    Coolify regenerates the compose file from its own database on every redeploy, so a
    container recreated by hand with a newer tag reverts to the image Coolify resolved
    (``com.docker.compose.image``) unless the tag is pinned in Coolify itself.
    """
    if labels.get("coolify.managed") != "true":
        return None
    ctx = {
        "managed": True,
        "type": labels.get("coolify.type"),
        "resource": labels.get("coolify.resourceName") or labels.get("coolify.name"),
        "project": labels.get("coolify.projectName"),
    }
    compose_image = labels.get("com.docker.compose.image") or ""
    if compose_image == image:
        ctx["recreate_image"] = {"image_id": image, "image_refs": [], "nginx_version": version}
    elif DIGEST.fullmatch(compose_image):
        ctx["recreate_image"] = _image_nginx_metadata(compose_image)
    else:
        ctx["recreate_image"] = {"image_id": None, "image_refs": [], "nginx_version": None}
    return ctx


def _probe_nginx_container(
    name: str,
    *,
    image: str | None = None,
    image_ref: str | None = None,
    labels: dict | None = None,
):
    image = image if image is not None else _docker_image_id(name)
    image_ref = image_ref if image_ref is not None else _docker_image_ref(name)
    labels = labels if labels is not None else {}
    try:
        run = subprocess.run(
            ["docker", "exec", name, "nginx", "-v"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        current = _docker_image_id(name)
        if current != image:
            return None, {"asset_id": name, "reason": "image_changed"}
        match = NGINX_VERSION_LINE.search((run.stderr or "") + "\n" + (run.stdout or ""))
        if run.returncode == 0 and match:
            ports = _docker_ports(name)
            packaging, packaging_evidence = _nginx_packaging(image, image_ref, match.group(1))
            asset = {
                "asset_id": name,
                "product": "nginx",
                "version": match.group(1),
                "image_digest": image,
                "image_ref": image_ref,
                "packaging": packaging,
                "packaging_evidence": packaging_evidence,
                "exposure": _asset_exposure(name, ports),
                "published": _published_bindings(ports),
                "observed_at": datetime.now(UTC).isoformat(),
            }
            coolify = _coolify_context(labels, image, match.group(1))
            if coolify is not None:
                asset["coolify"] = coolify
                asset["networks"] = _docker_networks(name)
                asset["routing_labels"] = _routing_label_kinds(labels)
            return asset, None
        if _looks_like_nginx(image_ref):
            return None, {"asset_id": name, "reason": "nginx_runtime_unverified"}
        declared = _label_nginx_version(labels)
        if declared:
            # Image metadata says nginx is embedded but `nginx -v` did not answer.
            return None, {
                "asset_id": name,
                "reason": "embedded_nginx_unverified",
                "declared_version": declared,
                "image_ref": image_ref,
            }
        return None, None
    except subprocess.TimeoutExpired:
        return None, {"asset_id": name, "reason": "runtime_probe_timeout"}


def _probe_php_container(name: str, *, image: str | None = None, image_ref: str | None = None):
    image = image if image is not None else _docker_image_id(name)
    try:
        # -n skips application php.ini and auto_prepend_file. No shell, env, labels or network.
        run = subprocess.run(
            ["docker", "exec", name, "php", "-n", "-r", "echo PHP_VERSION;"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        version = run.stdout.strip()
        current = _docker_image_id(name)
        if current != image:
            return None, {"asset_id": name, "reason": "image_changed"}
        if run.returncode == 0 and VERSION.fullmatch(version):
            resolved_ref = image_ref if image_ref is not None else _docker_image_ref(name)
            return {
                "asset_id": name,
                "product": "php",
                "version": version,
                "version_source": "exec",
                "image_digest": image,
                "image_ref": resolved_ref,
                "exposure": _asset_exposure(name, container_ports=HTTP_CONTAINER_PORTS),
                "observed_at": datetime.now(UTC).isoformat(),
            }, None
        # Absence from PATH does not prove that no embedded PHP runtime exists.
        return None, {"asset_id": name, "reason": "php_runtime_unverified"}
    except subprocess.TimeoutExpired:
        return None, {"asset_id": name, "reason": "runtime_probe_timeout"}


# apache/httpd often embeds mod_php without any PHP_* env (e.g. freshrss: Debian
# apache2 + libapache2-mod-php). Weak hint: probe, but a miss is not a coverage gap.
PHP_WEAK_HINT = re.compile(r"(?<![a-z0-9])(?:apache2|httpd)(?![a-z0-9])", re.I)


def _image_php_metadata(image_id: str) -> dict | None:
    """Read-only ``docker image inspect``: PHP and nginx signals from image metadata, no exec.

    Only the ``PHP_VERSION``, ``PHP_INI_DIR`` and ``NGINX_VERSION`` keys are read from Env; no
    other Env value is retained. Returns None when the image cannot be inspected.
    """
    try:
        raw = subprocess.check_output(
            ["docker", "image", "inspect", "--format", "{{json .Config}}", image_id],
            text=True,
            timeout=10,
        ).strip()
        config = json.loads(raw) or {}
    except (subprocess.SubprocessError, OSError, ValueError):
        return None
    if not isinstance(config, dict):
        return None
    signals: list[str] = []
    weak: list[str] = []
    nginx: list[str] = []
    version = None
    for item in config.get("Env") or []:
        if not isinstance(item, str):
            continue
        key, _, value = item.partition("=")
        if key == "PHP_VERSION":
            signals.append("env:PHP_VERSION")
            if VERSION.fullmatch(value):
                version = value
        elif key == "PHP_INI_DIR":
            signals.append("env:PHP_INI_DIR")
        elif key == "NGINX_VERSION":
            nginx.append("env:NGINX_VERSION")
    for field in ("Entrypoint", "Cmd"):
        tokens = config.get(field) or []
        if isinstance(tokens, str):
            tokens = [tokens]
        text = " ".join(t for t in tokens if isinstance(t, str))
        if "php" in text.lower():
            signals.append(field.lower())
        elif PHP_WEAK_HINT.search(text):
            weak.append(field.lower())
        if "nginx" in text.lower():
            nginx.append(field.lower())
    labels = config.get("Labels") or {}
    if isinstance(labels, dict):
        signals.extend(
            f"label:{key}"
            for key, value in sorted(labels.items())
            if "php" in f"{key}={value}".lower()
        )
        nginx.extend(
            f"label:{key}"
            for key, value in sorted(labels.items())
            if "nginx" in f"{key}={value}".lower()
        )
    return {
        "php_version": version,
        "signals": signals,
        "weak_signals": weak,
        "nginx_signals": nginx,
    }


def _php_rule(rules, name: str, image_ref: str) -> dict | None:
    """First ``php_probe_exclude`` / ``php_probe_include`` rule matching the container.

    ``container`` and ``image`` are fnmatch globs on the container name and image ref;
    every field given must match. A rule with neither field never matches.
    """
    for rule in rules or []:
        container = rule.get("container")
        image = rule.get("image")
        if container is None and image is None:
            continue
        if container is not None and not fnmatch.fnmatchcase(name, container):
            continue
        if image is not None and not fnmatch.fnmatchcase(image_ref or "", image):
            continue
        return rule
    return None


def _php_probe_plan(name: str, image_ref: str, policy: dict | None, meta: dict | None):
    """Decide how to observe PHP in a container before any ``docker exec``.

    Returns ``(mode, detail)``:
    - ``excluded``: config exclusion; no exec, always a gap.
    - ``env``: image Env declares ``PHP_VERSION``; use it, no exec.
    - ``probe``: PHP signal (env/entrypoint/cmd/label/image ref, include rule, or image
      metadata unreadable); exec ``php``, a miss is ``php_runtime_unverified``.
    - ``probe_quiet``: weak apache/httpd hint; exec ``php``, a miss is no sighting of PHP.
    - ``skip``: no PHP signal; no exec, no sighting. A running PHP is still found by its process.
    """
    policy = policy or {}
    rule = _php_rule(policy.get("exclude"), name, image_ref)
    if rule is not None:
        return "excluded", {
            "asset_id": name,
            "image_ref": image_ref,
            "reason": rule.get("reason", ""),
        }
    if meta is not None and meta["php_version"]:
        return "env", {"version": meta["php_version"], "signals": meta["signals"]}
    if _php_rule(policy.get("include"), name, image_ref) is not None:
        return "probe", {"signals": ["config:php_probe_include"]}
    if meta is None:
        return "probe", {"signals": ["image_metadata_unavailable"]}
    # Image labels only: container labels carry proxy routing rules (Coolify's
    # ``caddy_0.try_files ... /index.php``) that say nothing about the runtime.
    signals = list(meta["signals"])
    if "php" in (image_ref or "").lower():
        signals.append("image_ref")
    if signals:
        return "probe", {"signals": signals}
    if meta["weak_signals"]:
        return "probe_quiet", {"signals": meta["weak_signals"]}
    return "skip", {}


def _php_env_asset(name: str, image: str, image_ref: str, version: str) -> dict:
    return {
        "asset_id": name,
        "product": "php",
        "version": version,
        "version_source": "image_env",
        "image_digest": image,
        "image_ref": image_ref,
        "exposure": _asset_exposure(name, container_ports=HTTP_CONTAINER_PORTS),
        "observed_at": datetime.now(UTC).isoformat(),
    }


def _probe_container(name: str, php_policy: dict | None = None):
    """Returns ``(assets, gaps, php_excluded, sightings)`` for one running container.

    ``gaps`` are probes that failed. What was seen without its version goes to ``sightings``,
    which :func:`_unlinked_sightings` turns into gaps.
    """
    image = _docker_image_id(name)
    image_ref = _docker_image_ref(name)
    labels = _docker_labels(name)
    meta = _image_php_metadata(image)
    assets, gaps, excluded, sightings = [], [], [], []
    nginx_asset, nginx_gap = _probe_nginx_container(
        name, image=image, image_ref=image_ref, labels=labels
    )
    if nginx_asset is not None:
        assets.append(nginx_asset)
    elif nginx_gap is None:
        if meta is not None and meta["nginx_signals"]:
            details = {"nginx_signals": meta["nginx_signals"], "blocks_status": False}
            sightings.append(_Sighting(name, "nginx", "image", details=details))
    elif nginx_gap["reason"] in ("nginx_runtime_unverified", "embedded_nginx_unverified"):
        sightings.append(_Sighting(name, "nginx", "image", details=nginx_gap))
    else:
        gaps.append(nginx_gap)

    mode, detail = _php_probe_plan(name, image_ref, php_policy, meta)
    if mode == "excluded":
        excluded.append(detail)
        sightings.append(_Sighting(name, "php", "config", details={"excluded": True}))
    elif mode == "env":
        assets.append(_php_env_asset(name, image, image_ref, detail["version"]))
    elif mode != "skip":
        php_asset, php_gap = _probe_php_container(name, image=image, image_ref=image_ref)
        if php_asset is not None:
            assets.append(php_asset)
        elif php_gap["reason"] != "php_runtime_unverified":
            gaps.append(php_gap)
        elif mode == "probe":
            details = {"php_signals": detail["signals"]}
            sightings.append(_Sighting(name, "php", "image", details=details))
    return assets, gaps, excluded, sightings


def _tunnel_projects(rows) -> set[str]:
    """Compose projects that run a cloudflared container (tunnel ingress, no host port)."""
    return {
        project
        for _name, image_ref, project in rows
        if project and "cloudflared" in (image_ref or "").lower().split("/")[-1]
    }


def _matching_proxy(asset: dict, proxies: list[dict]) -> str | None:
    """Running proxy that could route this container's labels (kind + shared network).

    Unknown network membership on either side is treated as a match (conservative).
    """
    kinds = set(asset.get("routing_labels") or [])
    if not kinds:
        return None
    networks = asset.get("networks")
    for proxy in proxies:
        if proxy["kind"] != "coolify-proxy" and proxy["kind"] not in kinds:
            continue
        if networks is None or proxy.get("networks") is None:
            return proxy["name"]
        if set(networks) & set(proxy["networks"]):
            return proxy["name"]
    return None


def _exposure_context(
    asset: dict,
    tunnels: set[str],
    projects: dict[str, str],
    proxies: list[dict] | None = None,
) -> dict:
    """Human-readable reachability of an nginx asset.

    ``public_listener`` (non-loopback publish) > ``proxy_routed`` (routing labels and a
    matching running proxy) > ``local_bind_behind_tunnel`` > ``internal_only`` (no host
    binding, no proxy, network membership known) > ``local_only`` > ``unknown``.
    """
    project = projects.get(asset.get("asset_id", ""), "")
    tunnel = "cloudflared" if project and project in tunnels else None
    exposure = asset.get("exposure", "unknown")
    published = asset.get("published", [])
    bindings = _exposure_class(published)
    proxy = _matching_proxy(asset, proxies or [])
    networks = asset.get("networks")
    if exposure == "public" or bindings == "public":
        summary = "public_listener"
    elif proxy:
        summary = "proxy_routed"
    elif exposure == "local" and tunnel:
        summary = "local_bind_behind_tunnel"
    elif exposure == "local" and bindings == "none" and networks is not None:
        summary = "internal_only"
    elif exposure == "local":
        summary = "local_only"
    else:
        summary = "unknown"
    context = {
        "summary": summary,
        "published": published,
        "tunnel": tunnel,
    }
    if "networks" in asset or "routing_labels" in asset:
        context.update(
            {
                "host_bindings": bindings,
                "networks": networks,
                "routing_labels": asset.get("routing_labels") or [],
                "proxy": proxy,
                "running_proxies": sorted(p["name"] for p in proxies or []),
            }
        )
    return context


HOST_PROC = Path("/proc")
CONTAINER_MARKERS = (Path("/.dockerenv"), Path("/run/.containerenv"))


WEB_PRODUCTS = ("nginx", "php")
# The names that count as nginx or PHP. Processes and files on the disk are judged by the same
# rule, so that no name is known to only one of them. A tool that merely has such a name counts
# too: it stays unverified, which is the safe side.
PROGRAM_NAMES = {"nginx": ("nginx",), "php": ("php", "swoole-cli")}
# PHP as a library: libphp, mod_php, the plugins of uwsgi and unit.
PHP_LIBRARY = re.compile(r"php[^/]*\.so(?:\.|$)", re.I)
# What the program itself holds: the ``Server`` and ``X-Powered-By`` headers that it sends.
PROGRAM_VERSION = {
    "nginx": re.compile(rb"nginx/(\d+\.\d+\.\d+)"),
    "php": re.compile(rb"X-Powered-By: PHP/(\d+\.\d+\.\d+)"),
}
PROGRAM_MAX_BYTES = 512 * 1024 * 1024
PROGRAM_CHUNK_BYTES = 8 * 1024 * 1024
PROGRAM_OVERLAP_BYTES = 64  # longer than anything that is searched for


class _Sighting(NamedTuple):
    """One place where nginx or PHP was seen. ``container`` is None for the host."""

    container: str | None
    product: str
    source: str  # "process", "image" or "config"
    version: str | None = None  # of the running program, for "process"
    details: dict | None = None
    unreadable: bool = False  # "process": the program could not be opened, so no version


def _unlinked_sightings(assets: list[dict], sightings: list[_Sighting]) -> list[dict]:
    """The one place that decides whether a seen nginx or PHP has evidence of its version.

    Evidence is an asset of the same product in the same container. A process also has to run
    the version of that asset, because a container can hold several builds. Everything else is
    a gap, one for each container and product; nothing seen elsewhere cancels it.
    """
    evidence: dict[tuple, set] = {}
    for asset in assets:
        key = (asset["asset_id"], asset["product"])
        evidence.setdefault(key, set()).add(asset["version"])
    gaps: dict[tuple, dict] = {}
    for seen in sightings:
        key = (seen.container, seen.product)
        versions = evidence.get(key, set()) if seen.container is not None else set()
        if seen.source == "image" and versions:
            continue
        if seen.source == "process" and seen.version in versions:
            continue
        if seen.source == "process" and seen.unreadable and seen.version is None and versions:
            # The process could not be read (another user's process, a container's), and the
            # container has a verified asset of this product: unreadable, not a gap.
            continue
        gap = {
            "asset_id": "host" if seen.container is None else seen.container,
            "reason": f"{seen.product}_runtime_unverified",
            **(seen.details or {}),
        }
        if seen.container is None or (versions and seen.version is None):
            gap["blocks_status"] = False  # listed without changing the watch exit code
        first = gaps.setdefault(key, gap)
        if "blocks_status" not in gap:
            first.pop("blocks_status", None)
    return list(gaps.values())


def _container_of(pid: Path, container_ids: list[str]) -> str | None:
    """Which of the containers that ``docker ps`` showed the process belongs directly to.

    Podman, Kubernetes, LXC and containers inside a container are not probed by name, so what
    runs in them stays on the list of the host.
    """
    owners = [line.rsplit("/", 1)[-1] for line in (pid / "cgroup").read_text().splitlines()]
    for found in container_ids:
        pattern = rf"(?:docker-)?{re.escape(found)}[0-9a-f]*(?:\.scope)?"
        if found and any(re.fullmatch(pattern, owner) for owner in owners):
            return found
    return None


def _in_probed_container(pid: Path, container_ids: list[str]) -> bool:
    return _container_of(pid, container_ids) is not None


def names_product(name: str, product: str) -> bool:
    """Whether a program or process with this name counts as ``product``."""
    name = name.lower()
    return any(part in name for part in PROGRAM_NAMES[product])


def _search_program(program: IO[bytes], pattern: re.Pattern[bytes]) -> set[bytes]:
    """All that ``pattern`` finds in an open file, read in parts.

    Not with mmap: a file that shrinks meanwhile would then end this process.
    """
    found: set[bytes] = set()
    program.seek(0)
    kept, part = b"", program.read(PROGRAM_CHUNK_BYTES)
    while part:
        following = program.read(PROGRAM_CHUNK_BYTES)
        content = kept + part
        for match in pattern.finditer(content):
            # At the end of a part the match may be cut short; the next part has it in full.
            if not following or match.end() < len(content):
                found.add(match[match.lastindex or 0])
        kept, part = content[-PROGRAM_OVERLAP_BYTES:], following
    return found


def _program_version(
    path: Path, product: str, known: dict, denied: list | None = None
) -> str | None:
    """The version that a running program holds, read from its file. Nothing is executed.

    ``denied`` gets the path when the file could not be opened (not root, another user's
    process), as opposed to a file that was read and holds no single version."""
    try:
        # Without O_NONBLOCK, a pipe that took the place of the file would block here.
        with open(os.open(path, os.O_RDONLY | os.O_NONBLOCK), "rb") as program:
            info = os.fstat(program.fileno())
            key = (product, info.st_dev, info.st_ino)
            if key not in known:
                known[key] = None
                if stat.S_ISREG(info.st_mode) and 0 < info.st_size <= PROGRAM_MAX_BYTES:
                    found = _search_program(program, PROGRAM_VERSION[product])
                    if len(found) == 1:
                        known[key] = found.pop().decode()
            return known[key]
    except (OSError, ValueError):
        if denied is not None:
            denied.append(path)
        return None


def _running_products(pid: Path, known: dict) -> tuple[dict[str, str | None], bool]:
    """nginx and PHP that this process runs, with their versions, and whether all was readable.

    The name of a process is not enough: a script that starts with ``#!/usr/bin/php`` and a
    link give it another name, and a web server can load PHP as a module.
    """
    command = (pid / "comm").read_text(errors="replace").strip()
    names, readable = [command], True
    try:
        names.append(os.readlink(pid / "exe").rsplit("/", 1)[-1])
    except (FileNotFoundError, ProcessLookupError):
        pass  # a kernel thread, or a process that ended
    except OSError:
        readable = False
    try:
        maps = (pid / "maps").read_text(errors="replace")
    except (FileNotFoundError, ProcessLookupError):
        maps = ""
    except OSError:
        if command in ("apache2", "httpd"):
            return {"php": None}, False  # its PHP module cannot be ruled out
        maps, readable = "", False
    if any(name.startswith("runsc") for name in names):
        return dict.fromkeys(WEB_PRODUCTS), readable  # gVisor hides what runs inside

    products: dict[str, str | None] = {}
    denied: list = []
    if any(names_product(name, "nginx") for name in names):
        products["nginx"] = _program_version(pid / "exe", "nginx", known, denied)
    holders = {}  # the files of this process that may hold a PHP
    if any(names_product(name, "php") for name in names):
        holders[""] = pid / "exe"
    for line in maps.splitlines():
        path = line.partition("/")[2].removesuffix(" (deleted)")
        if path not in holders and PHP_LIBRARY.search(path.rsplit("/", 1)[-1]):
            start, end = (int(part, 16) for part in line.split()[0].split("-"))
            holders[path] = pid / "map_files" / f"{start:x}-{end:x}"
    if holders:
        # A program that loads libphp, and an extension of PHP, hold no version of their own.
        versions = {_program_version(path, "php", known, denied) for path in holders.values()} - {
            None
        }
        products["php"] = versions.pop() if len(versions) == 1 else None
    if products and _is_zombie(pid):
        return {}, readable
    return products, readable and not denied


def _is_zombie(pid: Path) -> bool:
    """A process that ended and only waits for its parent. It runs nothing."""
    try:
        return (pid / "stat").read_text(errors="replace").rpartition(")")[2].split()[:1] == ["Z"]
    except OSError:
        return False


def _process_sightings(containers: dict[str, str]) -> list[_Sighting]:
    """nginx and PHP in the process list. ``containers``: ID to name, as ``docker ps`` showed.

    A process whose container is unknown is one of the host. When there is no process list, or
    it shows nothing of a container, both products count as seen there. A list in which single
    processes cannot be read (``exe`` or ``maps`` of another user's process, as for a watch that
    does not run as root) is not a gap by itself: what was read still counts, the rest is unknown.
    """
    hidden = {"blocks_status": False}
    sightings, shown, known = [], set(), {}
    ids = list(containers)
    try:
        listed = complete = (HOST_PROC / "1" / "comm").exists() and not any(
            marker.exists() for marker in CONTAINER_MARKERS
        )
        pids = [path for path in HOST_PROC.iterdir() if path.name.isdigit()]
    except OSError:
        listed = complete = False
        pids = []
    for pid in pids:
        try:
            products, readable = _running_products(pid, known)
            complete = complete and readable
            try:
                owner = _container_of(pid, ids)
            except FileNotFoundError:
                if not (pid / "comm").exists():
                    continue
                owner = None
        except (FileNotFoundError, ProcessLookupError):
            continue  # the process ended meanwhile
        except OSError:
            complete = False
            continue
        shown.add(owner)
        for product, version in products.items():
            sightings.append(
                _Sighting(
                    containers.get(owner), product, "process", version, unreadable=not readable
                )
            )
    if not listed:
        sightings += [_Sighting(None, product, "process") for product in WEB_PRODUCTS]
    else:
        # Docker on another machine, or a container in a virtual machine.
        sightings += [
            _Sighting(name, product, "process", details=hidden)
            for found, name in containers.items()
            if found and found not in shown
            for product in WEB_PRODUCTS
        ]
    return sightings


def collect_inventory(
    budget_seconds: float = 180.0,
    max_workers: int = 4,
    php_policy: dict | None = None,
):
    """Probe running containers. ``php_policy``: ``{"exclude": [...], "include": [...]}``
    rule dicts (``container`` / ``image`` globs and a ``reason``) from
    ``[early_warning]`` in the config.
    """
    lines = subprocess.check_output(
        [
            "docker",
            "ps",
            "--format",
            '{{.Names}}\t{{.Image}}\t{{.Label "com.docker.compose.project"}}\t{{.ID}}',
        ],
        text=True,
        timeout=15,
    ).splitlines()
    rows, container_ids = [], []
    for line in lines:
        parts = (line.split("\t") + ["", "", ""])[:4]
        rows.append((parts[0], parts[1], parts[2]))
        container_ids.append(parts[3])
    names = [row[0] for row in rows]
    tunnels = _tunnel_projects(rows)
    projects = {name: project for name, _ref, project in rows}
    if len(names) > 200:
        raise ValueError("inventory_too_large")
    for name in names:
        if not CONTAINER_NAME.fullmatch(name):
            raise ValueError("invalid_container_name")
    assets, gaps, php_excluded, sightings = [], [], [], []
    deadline = time.monotonic() + budget_seconds
    with ThreadPoolExecutor(max_workers=max(1, max_workers)) as pool:
        futures = [pool.submit(_probe_container, name, php_policy) for name in names]
        for idx, fut in enumerate(futures):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                for pending in futures[idx:]:
                    pending.cancel()
                gaps.append({"reason": "runtime_collection_budget_exceeded"})
                break
            try:
                found_assets, found_gaps, found_excluded, found_seen = fut.result(timeout=remaining)
            except TimeoutError:
                for pending in futures[idx:]:
                    pending.cancel()
                gaps.append({"reason": "runtime_collection_budget_exceeded"})
                break
            assets.extend(found_assets)
            gaps.extend(found_gaps)
            php_excluded.extend(found_excluded)
            sightings.extend(found_seen)
    sightings.extend(_process_sightings(dict(zip(container_ids, names, strict=True))))
    gaps.extend(_unlinked_sightings(assets, sightings))
    nginx_assets = [a for a in assets if a.get("product") == "nginx"]
    proxies = _running_proxies(rows) if any(a.get("coolify") for a in nginx_assets) else []
    for asset in nginx_assets:
        asset["exposure_context"] = _exposure_context(asset, tunnels, projects, proxies)
    return {
        "observed_at": datetime.now(UTC).isoformat(),
        "assets": assets,
        "gaps": gaps,
        "php_probe_excluded": php_excluded,
        "scope": (
            "running containers: nginx -v (official and embedded images; packaging from "
            "image Env NGINX_VERSION / image history apt install); "
            "php from image PHP_VERSION env or php on PATH, only where image metadata "
            "signals PHP (env, entrypoint/cmd, labels, apache hint, config include); "
            "Coolify recreate image via labels; "
            "every nginx and PHP seen in the process list, the image metadata or a probe that has "
            "no matching version remains a coverage gap (host, Podman, Kubernetes, LXC, start "
            "scripts, programs off PATH, containers left out of the PHP probe)"
        ),
    }


def collect_php(
    budget_seconds: float = 120.0, max_workers: int = 4, php_policy: dict | None = None
):
    """Backward-compatible alias: inventory now includes nginx and php assets."""
    return collect_inventory(
        budget_seconds=budget_seconds, max_workers=max_workers, php_policy=php_policy
    )


def fresh(value, now, *, maximum_age=timedelta(minutes=45)):
    try:
        date = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return date.tzinfo is not None and now - maximum_age <= date <= (now + timedelta(minutes=5))
    except (ValueError, TypeError, AttributeError):
        return False


def _php_cases(asset, advisories, now):
    cases = []
    version = asset.get("version", "")
    exposure = asset.get("exposure", "unknown")
    for advisory in advisories:
        if advisory.get("product") != "php":
            continue
        fixed = [
            v
            for v in advisory["fixed_versions"]
            if VERSION.fullmatch(v) and v.split(".")[:2] == version.split(".")[:2]
        ]
        stamp = advisory.get("observed_at") or advisory.get("_intel_observed_at")
        valid = (
            VERSION.fullmatch(version)
            and DIGEST.fullmatch(asset.get("image_digest") or "")
            and fresh(asset.get("observed_at"), now)
            and fresh(stamp, now, maximum_age=timedelta(hours=2))
        )
        all_fixed = [v for v in advisory["fixed_versions"] if VERSION.fullmatch(v)]
        if fixed:
            fix_availability = "same_branch"
        elif all_fixed:
            fix_availability = "other_branch_only"
        else:
            fix_availability = "unreleased"
        if valid and fixed:
            threshold = min(fixed, key=lambda v: tuple(map(int, v.split("."))))
            if tuple(map(int, version.split("."))) >= tuple(map(int, threshold.split("."))):
                continue
        else:
            threshold = None
        if valid and threshold and exposure == "public":
            status = "actionable"
            reason = "upstream_version_match; public_http_listener; vendor_backport_unverified"
        elif valid and threshold:
            status = "potentially_affected"
            reason = "upstream_version_match; vendor_backport_and_web_exposure_unverified"
        else:
            status = "needs_evidence"
            reason = "upstream_version_match; vendor_backport_and_web_exposure_unverified"
        case_id = hashlib.sha256(
            json.dumps(
                [asset["asset_id"], asset.get("image_digest"), version, advisory["id"]],
                sort_keys=True,
            ).encode()
        ).hexdigest()
        case = {
            "case_id": case_id,
            "advisory_id": advisory["id"],
            "asset_id": asset["asset_id"],
            "product": "php",
            "installed": version,
            "image_digest": asset.get("image_digest"),
            "exposure": exposure,
            "fixed": threshold,
            "fixed_versions": all_fixed,
            # same_branch: a release fixes the installed branch. other_branch_only: fixed
            # only on other branches (the feed has no affected range, so this branch's
            # state is unknown). unreleased: no fixed release listed yet.
            "fix_availability": fix_availability,
            "published_at": advisory.get("published_at"),
            "status": status,
            "priority": "P1",
            "references": advisory["references"],
            "public_summary": advisory.get("public_summary", ""),
            "reason": reason,
            "next_steps": [
                "verify_vendor_patch",
                "prepare_image_update",
                "request_service_approval",
                "verify_runtime_after_update",
            ],
            "requires_approval": True,
            "executable": False,
        }
        if asset.get("image_ref"):
            case["image_ref"] = asset["image_ref"]
        cases.append(case)
    return cases


class _ImageScanEvidence:
    """Collects :func:`image_scan_evidence` one finding at a time."""

    def __init__(self) -> None:
        self.scanned: set[str] = set()
        self.packages: dict[str, dict[str, str]] = {}
        self.findings: dict[str, dict[str, list[dict]]] = {}

    def add(self, finding) -> None:
        if not isinstance(finding, dict) or finding.get("scanner") != "trivy-image":
            return
        meta = finding.get("metadata") or {}
        image_id = meta.get("image_id")
        if not isinstance(image_id, str) or not DIGEST.fullmatch(image_id):
            return
        self.scanned.add(image_id)
        if str(meta.get("target_type") or "").lower() not in DISTRO_TARGET_TYPES:
            return
        package = str(finding.get("affected") or "").split(" (", 1)[0]
        if not DISTRO_NGINX_PACKAGES.fullmatch(package):
            return
        installed = finding.get("current_version")
        if isinstance(installed, str):
            self.packages.setdefault(image_id, {})[package] = installed
        self.findings.setdefault(image_id, {}).setdefault(str(finding.get("id")), []).append(
            {
                "package": package,
                "installed": installed,
                "fixed": finding.get("fixed_version") or None,
            }
        )

    def result(self, report: dict | None, source: str | None) -> dict | None:
        """``report`` supplies the scan status and any findings not already added."""
        if not isinstance(report, dict):
            return None
        if (report.get("scanner_status") or {}).get("trivy-image") != "ok":
            return None
        evidence = (report.get("scanner_evidence") or {}).get("trivy-image") or {}
        listed = {i for i in evidence.get("scanned_image_ids") or [] if isinstance(i, str)}
        incomplete = {
            row.get("image_id")
            for row in evidence.get("incomplete") or []
            if isinstance(row, dict) and isinstance(row.get("image_id"), str)
        }
        for finding in report.get("findings") or []:
            self.add(finding)
        return {
            "source": source,
            "scanned_at": report.get("timestamp"),
            "scanned_image_ids": (listed | self.scanned) - incomplete,
            "packages": self.packages,
            "findings": self.findings,
        }


def image_scan_evidence(report: dict | None, source: str | None = None) -> dict | None:
    """Distro nginx evidence from a weekly scan report's ``trivy-image`` findings.

    Returns ``None`` when the report has no successful trivy-image run. Otherwise:
    ``scanned_image_ids`` (positive proof of a scan: evidence list or any finding,
    without images whose OS packages were not proven to be checked),
    ``packages`` (image ID -> distro nginx package -> installed version) and ``findings``
    (image ID -> CVE -> package rows). Only Debian/Ubuntu OS-package findings count.
    """
    return _ImageScanEvidence().result(report, source)


def load_image_scan_evidence(path: Path) -> dict | None:
    """:func:`image_scan_evidence` of a report file, without loading the file whole."""
    header, collected = read_report(path, _ImageScanEvidence, _ImageScanEvidence.add)
    return collected.result(header, path.name)


def update_advisory_first_seen(ledger: dict | None, advisories, now) -> dict:
    """``{advisory_id: first_seen_iso}`` for nginx advisories, pruned to current ones."""
    ledger = ledger if isinstance(ledger, dict) else {}
    out = {}
    for advisory in advisories:
        if advisory.get("product") != "nginx" or not isinstance(advisory.get("id"), str):
            continue
        seen = ledger.get(advisory["id"])
        out[advisory["id"]] = seen if isinstance(seen, str) else now.isoformat()
    return out


def _with_distro_evidence(asset: dict, image_scan: dict | None) -> dict:
    """Upgrade an nginx asset to ``embedded_distro`` when trivy-image saw a dpkg nginx."""
    if asset.get("product") != "nginx" or asset.get("packaging") == "official_image":
        return asset
    packages = ((image_scan or {}).get("packages") or {}).get(asset.get("image_digest"), {})
    for name in (
        "nginx",
        "nginx-core",
        "nginx-full",
        "nginx-light",
        "nginx-extras",
        "nginx-common",
    ):
        dpkg = distro_package_version(packages.get(name), asset.get("version"))
        if dpkg:
            asset = {**asset, "distro_package_version": dpkg}
            if asset.get("packaging") != "embedded_distro":
                asset["packaging"] = "embedded_distro"
                asset["packaging_evidence"] = "trivy_image_dpkg_version"
            break
    return asset


def _parse_stamp(value) -> datetime | None:
    try:
        stamp = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return stamp if stamp.tzinfo is not None else None


def _distro_judgement(asset, advisory, image_scan, first_seen):
    """``(verdict, detail)`` for a distro-packaged nginx; verdict in
    ``unfixed`` / ``fixed`` / ``unverified``. Absence from trivy-image clears a case only
    when the image was scanned and hardshell knew the advisory ``DISTRO_DB_LAG`` before.
    """
    image_id = asset.get("image_digest")
    if not image_scan or image_id not in image_scan.get("scanned_image_ids", set()):
        return "unverified", {"image_scan": "image_not_scanned"}
    detail = {"image_scan": image_scan.get("source"), "scanned_at": image_scan.get("scanned_at")}
    rows = (image_scan.get("findings") or {}).get(image_id, {}).get(advisory["id"])
    if rows:
        return "unfixed", {**detail, "trivy_image": rows}
    scanned_at = _parse_stamp(image_scan.get("scanned_at"))
    seen = _parse_stamp((first_seen or {}).get(advisory["id"]))
    if scanned_at is None or seen is None or seen + DISTRO_DB_LAG > scanned_at:
        return "unverified", {
            **detail,
            "advisory_first_seen": (first_seen or {}).get(advisory["id"]),
            "note": "advisory_newer_than_image_scan",
        }
    return "fixed", detail


def _nginx_cases(asset, advisories, now, image_scan=None, first_seen=None):
    cases = []
    version = asset.get("version", "")
    exposure = asset.get("exposure", "unknown")
    for advisory in advisories:
        if advisory.get("product") != "nginx":
            continue
        floors = [v for v in advisory.get("fixed_versions", []) if VERSION.fullmatch(v)]
        ranges = advisory.get("vulnerable_ranges") or []
        stamp = advisory.get("observed_at") or advisory.get("_intel_observed_at")
        valid = (
            VERSION.fullmatch(version)
            and DIGEST.fullmatch(asset.get("image_digest") or "")
            and fresh(asset.get("observed_at"), now)
            and fresh(stamp, now, maximum_age=timedelta(hours=2))
            and bool(floors)
            and bool(ranges)
        )
        affected = valid and nginx_version_affected(version, floors, ranges)
        if valid and not affected:
            continue
        severity = (advisory.get("severity") or "unknown").lower()
        if affected and exposure == "public" and severity in {"critical", "major", "high"}:
            status = "actionable"
            priority = "P1"
        elif affected:
            status = "potentially_affected"
            priority = "P1" if severity in {"critical", "major", "high"} else "P2"
        else:
            status = "needs_evidence"
            priority = "P1" if severity in {"critical", "major", "high"} else "P2"
        threshold = min(floors, key=lambda v: tuple(map(int, v.split(".")))) if floors else None
        case_id = hashlib.sha256(
            json.dumps(
                [asset["asset_id"], asset.get("image_digest"), version, advisory["id"]],
                sort_keys=True,
            ).encode()
        ).hexdigest()
        packaging = asset.get("packaging")
        # An official upstream image has no distro backports: its version is the effective
        # version, so "backport unverified" would be wrong. Other packagings keep the token.
        reason = "nginx_upstream_version_in_vulnerable_range"
        if packaging != "official_image":
            reason += "; distro_backport_unverified"
        next_steps = [
            "verify_vendor_patch",
            "prepare_image_update",
            "request_service_approval",
            "verify_runtime_after_update",
        ]
        distro = None
        if packaging == "embedded":
            reason = "embedded_nginx_in_non_nginx_image; " + reason
            next_steps = ["check_distro_security_tracker", *next_steps]
        elif packaging == "embedded_distro":
            # The upstream version string says nothing about Debian/Ubuntu backports:
            # judge from the distro-aware trivy-image scan of this exact image instead.
            verdict, distro = _distro_judgement(asset, advisory, image_scan, first_seen)
            next_steps = ["check_distro_security_tracker", *next_steps]
            if not affected:
                pass  # upstream evidence invalid: stays needs_evidence
            elif verdict == "unfixed":
                reason = "distro_package_unfixed"  # never auto-cleared
            elif verdict == "fixed":
                status, priority, reason = "not_affected", "P3", "distro_backport_fixed"
                next_steps = []
            elif status == "potentially_affected":
                status, priority, reason = "needs_evidence", "P3", "distro_backport_unverified"
            else:
                # actionable (public listener, high severity) stays until trivy evidence.
                reason = "distro_backport_unverified; " + reason
        context = asset.get("exposure_context")
        if (
            context
            and context.get("summary") == "local_bind_behind_tunnel"
            and status != "not_affected"
        ):
            reason += "; local_bind_reachable_via_tunnel"
        case = {
            "case_id": case_id,
            "advisory_id": advisory["id"],
            "asset_id": asset["asset_id"],
            "product": "nginx",
            "installed": version,
            "running_version": version,
            "image_digest": asset.get("image_digest"),
            "image_ref": asset.get("image_ref"),
            "exposure": exposure,
            "severity": severity,
            "fixed": threshold,
            "fixed_versions": floors,
            "status": status,
            "priority": priority,
            "references": advisory.get("references", []),
            "public_summary": advisory.get("public_summary", ""),
            "reason": reason,
            "next_steps": next_steps,
            "requires_approval": True,
            "executable": False,
        }
        for key in (
            "packaging",
            "packaging_evidence",
            "distro_package_version",
            "exposure_context",
        ):
            if asset.get(key):
                case[key] = asset[key]
        if distro is not None:
            case["distro_evidence"] = distro
        if asset.get("coolify"):
            case["coolify_managed"] = True
        cases.append(case)
    return cases


def _coolify_recreate_gaps(asset, advisories):
    """Coverage gap when a Coolify redeploy would bring back a vulnerable nginx image.

    Uses the same advisory floors/ranges as the nginx cases (the "minimum safe tag").
    """
    coolify = asset.get("coolify")
    if not coolify or asset.get("product") != "nginx":
        return []
    recreate = coolify.get("recreate_image") or {}
    if recreate.get("image_id") and recreate.get("image_id") == asset.get("image_digest"):
        # Recreate keeps the running image; any exposure is already an nginx case.
        return []
    recreate_version = recreate.get("nginx_version")
    context = asset.get("exposure_context") or _exposure_context(asset, set(), {})
    internal = context.get("summary") == "internal_only"
    base = {
        "asset_id": asset.get("asset_id"),
        "product": "nginx",
        "running_version": asset.get("version"),
        "recreate_image_id": recreate.get("image_id"),
        "recreate_image_refs": recreate.get("image_refs", []),
        "coolify_resource": coolify.get("resource"),
        "playbook": "operations/playbooks/nginx-upgrade.md#coolify-pin",
        "exposure_context": context,
        # internal_only: reachable only from containers on the same docker network.
        # Still listed (with playbook), but must not fail watch/ops-check on its own.
        "priority": "low" if internal else "normal",
        "blocks_status": not internal,
    }
    if not recreate_version or not VERSION.fullmatch(recreate_version):
        return [{**base, "reason": "coolify_recreate_image_unverified"}]
    hits = []
    for advisory in advisories:
        if advisory.get("product") != "nginx":
            continue
        floors = [v for v in advisory.get("fixed_versions", []) if VERSION.fullmatch(v)]
        ranges = advisory.get("vulnerable_ranges") or []
        if floors and ranges and nginx_version_affected(recreate_version, floors, ranges):
            same_branch = [v for v in floors if v.split(".")[:2] == recreate_version.split(".")[:2]]
            hits.append((advisory["id"], max(same_branch or floors, key=_vkey)))
    if not hits:
        return []
    return [
        {
            **base,
            "reason": "coolify_recreate_reverts_nginx",
            "recreate_version": recreate_version,
            "advisory_ids": sorted({h[0] for h in hits}),
            # Minimum safe tag to pin in Coolify (highest floor across matching advisories).
            "fixed": max((h[1] for h in hits), key=_vkey),
        }
    ]


def blocking_coverage_gaps(gaps) -> list[dict]:
    """Coverage gaps that need follow-up (watch exit 2 / ops-check).

    ``php_runtime_unverified`` (a PHP that was seen without evidence of its version) stays listed
    for weekly review only; ``blocks_status: false`` marks low-priority gaps (internal_only Coolify
    recreate) that stay listed only.
    """
    return [
        g
        for g in gaps or []
        if isinstance(g, dict)
        and g.get("reason") != "php_runtime_unverified"
        and g.get("blocks_status") is not False
    ]


def _vkey(version: str):
    return tuple(map(int, version.split(".")))


# A KEV catalog older than this is not used to promote anything.
KEV_MAX_AGE = timedelta(hours=48)


def _apply_kev(cases: list[dict], kev: dict, now) -> list[dict]:
    """Join the CISA KEV catalog onto cases by CVE; returns feed gaps.

    A case whose CVE is listed gets ``kev: True`` (the advice table reads it). An affected
    case (``potentially_affected``: valid evidence, vulnerable version) is promoted to
    ``actionable``/``P1`` whatever its exposure, with ``kev_listed`` in the reason. Cases
    without evidence stay ``needs_evidence``. A catalog that is missing or older than
    ``KEV_MAX_AGE`` promotes nothing and is reported as a feed gap.
    """
    if not fresh(kev.get("observed_at"), now, maximum_age=KEV_MAX_AGE):
        return [{"source": "cisa-kev", "reason": "kev_stale_or_missing"}]
    listed = kev.get("cves") or {}
    for case in cases:
        added = listed.get(case.get("advisory_id"))
        if added is None or case.get("status") == "not_affected":
            continue
        case["kev"] = True
        if added:
            case["kev_date_added"] = added
        if case.get("status") == "potentially_affected":
            case["status"] = "actionable"
            case["priority"] = "P1"
            case["reason"] = f"{case.get('reason', '')}; kev_listed".lstrip("; ")
    return []


def build_report(
    intel, inventory, now=None, *, image_scan=None, advisory_first_seen=None, kev=None
):
    """``image_scan``: :func:`image_scan_evidence` of the latest weekly report;
    ``advisory_first_seen``: :func:`update_advisory_first_seen` ledger. Both only affect
    distro-packaged (``embedded_distro``) nginx cases. ``kev``: a
    :func:`hardshell.intel.kev.fetch_kev_catalog` result (``None`` leaves KEV out).
    """
    now = now or datetime.now(UTC)
    cases = []
    gaps = list(intel.get("gaps", []))
    if not fresh(intel.get("observed_at"), now, maximum_age=timedelta(hours=2)):
        gaps.append({"source": "vendor", "reason": "stale_or_missing_observation"})
    advisories = []
    for advisory in intel.get("advisories", []):
        item = dict(advisory)
        item["_intel_observed_at"] = intel.get("observed_at")
        advisories.append(item)
    coverage_gaps = list(inventory.get("gaps", []))
    assets = [_with_distro_evidence(a, image_scan) for a in inventory["assets"]]
    for asset in assets:
        product = asset.get("product")
        if product == "php":
            cases.extend(_php_cases(asset, advisories, now))
        elif product == "nginx":
            cases.extend(_nginx_cases(asset, advisories, now, image_scan, advisory_first_seen))
            coverage_gaps.extend(_coolify_recreate_gaps(asset, advisories))
    if kev is not None:
        gaps.extend(_apply_kev(cases, kev, now))
    open_cases = [c for c in cases if c.get("status") != "not_affected"]
    status = "needs_review" if open_cases else "insufficient_evidence"
    if any(c.get("status") == "actionable" for c in cases):
        status = "actionable"
    return {
        "schema_version": 1,
        "generated_at": now.isoformat(),
        "status": status,
        "scope": inventory.get("scope", "supplied inventory only"),
        "source_observed_at": intel.get("observed_at"),
        "source_requests": intel.get("source_requests", []),
        "feed_gaps": gaps,
        "coverage_gaps": coverage_gaps,
        "php_probe_excluded": list(inventory.get("php_probe_excluded", [])),
        "cases": cases,
        "observed_runtimes": [
            {
                k: a.get(k)
                for k in (
                    "asset_id",
                    "product",
                    "version",
                    "version_source",
                    "image_digest",
                    "image_ref",
                    "packaging",
                    "packaging_evidence",
                    "distro_package_version",
                    "exposure",
                    "exposure_context",
                    "observed_at",
                )
                if a.get(k) is not None
            }
            for a in assets
        ],
        "distro_evidence_source": (
            {
                "report": image_scan.get("source"),
                "scanned_at": image_scan.get("scanned_at"),
                "images_scanned": len(image_scan.get("scanned_image_ids") or ()),
            }
            if image_scan
            else None
        ),
        "execution_enabled": False,
    }
