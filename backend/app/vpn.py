from __future__ import annotations

import asyncio
import base64
import copy
import datetime as dt
import json
import os
import re
import secrets
import tempfile
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, quote, unquote, urlparse

import httpx
import yaml

from .config import settings

ROUTER_INFRA_KEYS = (
    "external-controller",
    "secret",
    "mixed-port",
    "socks-port",
    "redir-port",
    "tproxy-port",
    "allow-lan",
    "bind-address",
    "log-level",
    "tcp-concurrent",
    "unified-delay",
    "tun",
    "hosts",
    "dns",
    "sniffer",
    "listeners",
)

BUILTIN_PROXIES = {"DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE"}
BACKUP_NAME_RE = re.compile(r"^config-\d{8}-\d{6}(?:-[a-z0-9]+)?\.yaml$")


def _mihomo_headers() -> dict[str, str]:
    headers = {"Accept": "application/json"}
    if settings.MIHOMO_SECRET:
        headers["Authorization"] = f"Bearer {settings.MIHOMO_SECRET}"
    return headers


def _backups_dir() -> Path:
    d = settings.MIHOMO_DIR / "backups"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _subscriptions_file() -> Path:
    return settings.DATA_DIR / "vpn_subscriptions.json"


def _load_subscriptions() -> list[dict[str, Any]]:
    p = _subscriptions_file()
    if not p.is_file():
        return []
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except Exception:
        return []


def _save_subscriptions(items: list[dict[str, Any]]) -> None:
    p = _subscriptions_file()
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(items, ensure_ascii=False, indent=2), encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, p)


def _dump_yaml(data: dict[str, Any]) -> str:
    return yaml.safe_dump(
        data,
        allow_unicode=True,
        sort_keys=False,
        default_flow_style=False,
        width=160,
    )


def _try_b64_decode(raw: str) -> str:
    s = "".join(raw.strip().split())
    if not s:
        return ""
    pad = "=" * ((4 - len(s) % 4) % 4)
    try:
        decoded = base64.urlsafe_b64decode(s + pad)
        return decoded.decode("utf-8", errors="strict")
    except Exception:
        try:
            decoded = base64.b64decode(s + pad)
            return decoded.decode("utf-8", errors="strict")
        except Exception:
            return ""


def _parse_proxy_uri(line: str, idx: int) -> dict[str, Any] | None:
    uri = line.strip()
    if not uri or uri.startswith("#"):
        return None
    low = uri.lower()

    if low.startswith("vless://"):
        parsed = urlparse(uri)
        qs = {k: v[0] for k, v in parse_qs(parsed.query).items() if v}
        name = unquote(parsed.fragment).strip() or f"VLESS-{idx}"
        if not parsed.hostname or not parsed.username:
            return None
        proxy: dict[str, Any] = {
            "name": name,
            "type": "vless",
            "server": parsed.hostname,
            "port": parsed.port or 443,
            "uuid": unquote(parsed.username),
            "udp": True,
            "network": qs.get("type", "tcp"),
        }
        if qs.get("flow"):
            proxy["flow"] = qs["flow"]
        sec = qs.get("security", "").lower()
        if sec in ("tls", "reality"):
            proxy["tls"] = True
            if qs.get("sni"):
                proxy["servername"] = qs["sni"]
            if qs.get("fp"):
                proxy["client-fingerprint"] = qs["fp"]
            if qs.get("alpn"):
                proxy["alpn"] = [a for a in qs["alpn"].split(",") if a]
            if sec == "reality":
                ropts: dict[str, Any] = {}
                if qs.get("pbk"):
                    ropts["public-key"] = qs["pbk"]
                if qs.get("sid"):
                    ropts["short-id"] = qs["sid"]
                if ropts:
                    proxy["reality-opts"] = ropts
        if proxy["network"] == "ws":
            ws_opts: dict[str, Any] = {"path": qs.get("path", "/")}
            if qs.get("host"):
                ws_opts["headers"] = {"Host": qs["host"]}
            proxy["ws-opts"] = ws_opts
        elif proxy["network"] == "grpc":
            if qs.get("serviceName"):
                proxy["grpc-opts"] = {"grpc-service-name": qs["serviceName"]}
        return proxy

    if low.startswith("trojan://"):
        parsed = urlparse(uri)
        qs = {k: v[0] for k, v in parse_qs(parsed.query).items() if v}
        name = unquote(parsed.fragment).strip() or f"Trojan-{idx}"
        if not parsed.hostname or not parsed.username:
            return None
        proxy = {
            "name": name,
            "type": "trojan",
            "server": parsed.hostname,
            "port": parsed.port or 443,
            "password": unquote(parsed.username),
            "udp": True,
        }
        if qs.get("sni"):
            proxy["sni"] = qs["sni"]
        if qs.get("fp"):
            proxy["client-fingerprint"] = qs["fp"]
        if qs.get("allowInsecure") in ("1", "true"):
            proxy["skip-cert-verify"] = True
        if qs.get("type") == "ws":
            proxy["network"] = "ws"
            ws_opts = {"path": qs.get("path", "/")}
            if qs.get("host"):
                ws_opts["headers"] = {"Host": qs["host"]}
            proxy["ws-opts"] = ws_opts
        return proxy

    if low.startswith("vmess://"):
        decoded = _try_b64_decode(uri[8:])
        if not decoded:
            return None
        try:
            obj = json.loads(decoded)
        except json.JSONDecodeError:
            return None
        if not obj.get("add") or not obj.get("id"):
            return None
        proxy = {
            "name": str(obj.get("ps") or f"VMess-{idx}").strip(),
            "type": "vmess",
            "server": obj["add"],
            "port": int(obj.get("port") or 443),
            "uuid": obj["id"],
            "alterId": int(obj.get("aid") or 0),
            "cipher": obj.get("scy") or "auto",
            "udp": True,
        }
        if str(obj.get("tls", "")).lower() == "tls":
            proxy["tls"] = True
            if obj.get("sni"):
                proxy["servername"] = obj["sni"]
        net = obj.get("net", "tcp")
        if net and net != "tcp":
            proxy["network"] = net
            if net == "ws":
                ws_opts = {"path": obj.get("path") or "/"}
                if obj.get("host"):
                    ws_opts["headers"] = {"Host": obj["host"]}
                proxy["ws-opts"] = ws_opts
        return proxy

    if low.startswith("ss://"):
        parsed = urlparse(uri)
        name = unquote(parsed.fragment).strip() or f"SS-{idx}"
        user_info = unquote(parsed.username or "")
        password = unquote(parsed.password or "")
        host = parsed.hostname
        port = parsed.port
        if user_info and not password and ":" not in user_info:
            dec = _try_b64_decode(user_info)
            if ":" in dec:
                user_info, password = dec.split(":", 1)
        elif not host:
            body = uri[5:].split("#", 1)[0]
            dec = _try_b64_decode(body)
            if "@" in dec and ":" in dec:
                creds, addr = dec.rsplit("@", 1)
                if ":" in creds and ":" in addr:
                    user_info, password = creds.split(":", 1)
                    host, port_s = addr.rsplit(":", 1)
                    port = int(port_s)
        if not host or not port or not user_info:
            return None
        return {
            "name": name,
            "type": "ss",
            "server": host,
            "port": int(port),
            "cipher": user_info,
            "password": password,
            "udp": True,
        }

    if low.startswith("hysteria2://") or low.startswith("hy2://"):
        parsed = urlparse(uri)
        qs = {k: v[0] for k, v in parse_qs(parsed.query).items() if v}
        name = unquote(parsed.fragment).strip() or f"Hy2-{idx}"
        if not parsed.hostname or not parsed.username:
            return None
        proxy = {
            "name": name,
            "type": "hysteria2",
            "server": parsed.hostname,
            "port": parsed.port or 443,
            "password": unquote(parsed.username),
        }
        if qs.get("sni"):
            proxy["sni"] = qs["sni"]
        if qs.get("insecure") in ("1", "true"):
            proxy["skip-cert-verify"] = True
        if qs.get("obfs"):
            proxy["obfs"] = qs["obfs"]
            if qs.get("obfs-password"):
                proxy["obfs-password"] = qs["obfs-password"]
        return proxy

    return None


def parse_incoming_config(raw_text: str) -> tuple[dict[str, Any], str]:
    """Parse Clash/Mihomo YAML (plain or base64) or proxy URI subscription list."""
    text = raw_text.strip()
    if not text:
        raise ValueError("Конфиг пуст.")

    def _as_yaml_dict(candidate: str) -> dict[str, Any] | None:
        try:
            loaded = yaml.safe_load(candidate)
            if isinstance(loaded, dict) and any(
                k in loaded
                for k in ("proxies", "proxy-providers", "proxy-groups", "rules")
            ):
                return loaded
        except yaml.YAMLError:
            return None
        return None

    parsed_yaml = _as_yaml_dict(text)
    if parsed_yaml is not None:
        return parsed_yaml, "mihomo_yaml"

    # Try URI list directly
    def _as_uri_list(candidate: str) -> list[dict[str, Any]]:
        proxies: list[dict[str, Any]] = []
        seen_names: dict[str, int] = {}
        for i, line in enumerate(candidate.splitlines(), start=1):
            p = _parse_proxy_uri(line, i)
            if p:
                base_name = p["name"]
                if base_name in seen_names:
                    seen_names[base_name] += 1
                    p["name"] = f"{base_name} #{seen_names[base_name]}"
                else:
                    seen_names[base_name] = 1
                proxies.append(p)
        return proxies

    uris = _as_uri_list(text)
    if uris:
        return {"proxies": uris}, "uri_list"

    # Try base64 decode -> YAML or URI list
    decoded = _try_b64_decode(text)
    if decoded:
        parsed_b64_yaml = _as_yaml_dict(decoded)
        if parsed_b64_yaml is not None:
            return parsed_b64_yaml, "base64_yaml"
        uris_b64 = _as_uri_list(decoded)
        if uris_b64:
            return {"proxies": uris_b64}, "base64_uri_list"

    raise ValueError(
        "Не удалось распознать формат. Поддерживаются Clash/Mihomo YAML, "
        "base64-подписки и ссылки vless://, trojan://, vmess://, ss://, hy2://."
    )


def _merge_configs(
    current: dict[str, Any],
    incoming: dict[str, Any],
    mode: str = "smart_merge",
    preserve_router_blocks: bool = True,
) -> tuple[dict[str, Any], list[str]]:
    """Merge incoming config with current OpenWrt Mihomo config safely."""
    preserved: list[str] = []
    inc_proxies = incoming.get("proxies")
    inc_groups = incoming.get("proxy-groups")

    if mode == "full_replace":
        merged = copy.deepcopy(incoming)
        if preserve_router_blocks:
            for key in ("external-controller", "secret", "listeners"):
                if key in current and key not in merged:
                    merged[key] = copy.deepcopy(current[key])
                    preserved.append(key)
        return _fix_listener_targets(merged), preserved

    if mode == "proxies_only" or (
        mode == "smart_merge" and not inc_groups and isinstance(inc_proxies, list)
    ):
        merged = copy.deepcopy(current)
        if isinstance(inc_proxies, list) and inc_proxies:
            old_names = {
                p.get("name")
                for p in (current.get("proxies") or [])
                if isinstance(p, dict) and p.get("name")
            }
            new_names = [
                p["name"] for p in inc_proxies if isinstance(p, dict) and p.get("name")
            ]
            merged["proxies"] = copy.deepcopy(inc_proxies)

            # Refresh proxy lists in existing groups while keeping nested group references & DIRECT/REJECT
            groups = merged.get("proxy-groups") or []
            group_names = {g.get("name") for g in groups if isinstance(g, dict)}
            for g in groups:
                if not isinstance(g, dict) or not isinstance(g.get("proxies"), list):
                    continue
                kept_special = [
                    x
                    for x in g["proxies"]
                    if x in BUILTIN_PROXIES or x in group_names
                ]
                had_nodes = any(x in old_names for x in g["proxies"])
                if had_nodes:
                    # Preserve non-node references first, then append all fresh nodes
                    updated = list(kept_special)
                    for nm in new_names:
                        if nm not in updated:
                            updated.append(nm)
                    g["proxies"] = updated
        if incoming.get("proxy-providers"):
            merged["proxy-providers"] = copy.deepcopy(incoming["proxy-providers"])
        for key in ROUTER_INFRA_KEYS:
            if key in current:
                preserved.append(key)
        preserved.extend(["proxy-groups (структура)", "rules"])
        return _fix_listener_targets(merged), preserved

    # Default: smart_merge -> keep router infra, update proxies / groups / rules from incoming
    merged = {}
    if preserve_router_blocks:
        for key in ROUTER_INFRA_KEYS:
            if key in current:
                merged[key] = copy.deepcopy(current[key])
                preserved.append(key)
    else:
        for key in ROUTER_INFRA_KEYS:
            if key in incoming:
                merged[key] = copy.deepcopy(incoming[key])
            elif key in current and key in ("external-controller", "listeners"):
                merged[key] = copy.deepcopy(current[key])
                preserved.append(key)

    # Copy VPN payload sections from incoming (fallback to current if absent in incoming)
    for key in ("proxies", "proxy-providers", "proxy-groups", "rule-providers", "rules"):
        if key in incoming and incoming[key]:
            merged[key] = copy.deepcopy(incoming[key])
        elif key in current:
            merged[key] = copy.deepcopy(current[key])
            if key not in preserved:
                preserved.append(key)

    # Preserve any extra non-conflicting top-level keys from incoming
    for k, v in incoming.items():
        if k not in merged and k not in ROUTER_INFRA_KEYS:
            merged[k] = copy.deepcopy(v)

    return _fix_listener_targets(merged), preserved


def _fix_listener_targets(cfg: dict[str, Any]) -> dict[str, Any]:
    """Ensure listeners (e.g. stasuck-llm) point to an existing proxy group after config swap."""
    listeners = cfg.get("listeners")
    if not isinstance(listeners, list):
        return cfg
    groups = [
        g.get("name")
        for g in (cfg.get("proxy-groups") or [])
        if isinstance(g, dict) and g.get("name")
    ]
    proxies = [
        p.get("name")
        for p in (cfg.get("proxies") or [])
        if isinstance(p, dict) and p.get("name")
    ]
    valid_targets = set(groups) | set(proxies) | BUILTIN_PROXIES
    preferred_group = groups[0] if groups else (proxies[0] if proxies else "DIRECT")
    for lst in listeners:
        if isinstance(lst, dict) and lst.get("proxy"):
            if lst["proxy"] not in valid_targets:
                lst["proxy"] = preferred_group
    return cfg


async def validate_mihomo_yaml(yaml_text: str) -> tuple[bool, str]:
    """Validate candidate YAML using real `/usr/bin/mihomo -t`."""
    fd, tmp_path = tempfile.mkstemp(prefix="gvsrv-mihomo-", suffix=".yaml", dir="/tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(yaml_text)
        proc = await asyncio.create_subprocess_exec(
            settings.MIHOMO_BIN,
            "-t",
            "-d",
            str(settings.MIHOMO_DIR),
            "-f",
            tmp_path,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=20)
        text = out.decode("utf-8", errors="replace").strip()
        return proc.returncode == 0, text
    except Exception as exc:
        return False, str(exc)
    finally:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass


def _load_current_config() -> tuple[dict[str, Any], str]:
    raw = settings.MIHOMO_CONFIG.read_text(encoding="utf-8", errors="replace")
    parsed = yaml.safe_load(raw) or {}
    if not isinstance(parsed, dict):
        parsed = {}
    return parsed, raw


async def fetch_subscription_url(url: str) -> str:
    url = url.strip()
    if not (url.startswith("https://") or url.startswith("http://")):
        raise ValueError("URL подписки должен начинаться с http:// или https://")
    headers = {
        "User-Agent": "clash-verge/v2.0.3 mihomo/1.19.26",
        "Accept": "*/*",
    }
    async with httpx.AsyncClient(
        timeout=25.0,
        follow_redirects=True,
        verify=True,
    ) as client:
        resp = await client.get(url, headers=headers)
        resp.raise_for_status()
        if len(resp.content) > 6 * 1024 * 1024:
            raise ValueError("Ответ подписки превышает 6 МБ.")
        return resp.text


async def preview_config_update(
    *,
    content: str = "",
    url: str = "",
    mode: str = "smart_merge",
    preserve_router_blocks: bool = True,
) -> dict[str, Any]:
    if url.strip():
        raw_input = await fetch_subscription_url(url.strip())
    else:
        raw_input = content

    incoming, detected_format = parse_incoming_config(raw_input)
    current, _ = _load_current_config()

    merged, preserved = _merge_configs(
        current,
        incoming,
        mode=mode,
        preserve_router_blocks=preserve_router_blocks,
    )
    rendered_yaml = _dump_yaml(merged)
    valid, check_output = await validate_mihomo_yaml(rendered_yaml)

    old_names = [
        p.get("name", "")
        for p in (current.get("proxies") or [])
        if isinstance(p, dict) and p.get("name")
    ]
    new_names = [
        p.get("name", "")
        for p in (merged.get("proxies") or [])
        if isinstance(p, dict) and p.get("name")
    ]
    old_set, new_set = set(old_names), set(new_names)
    added = [n for n in new_names if n not in old_set]
    removed = [n for n in old_names if n not in new_set]
    groups = [
        {
            "name": g.get("name", ""),
            "type": g.get("type", ""),
            "count": len(g.get("proxies") or []),
        }
        for g in (merged.get("proxy-groups") or [])
        if isinstance(g, dict)
    ]

    return {
        "valid": valid,
        "detected_format": detected_format,
        "mode": mode,
        "check_output": check_output,
        "summary": {
            "old_proxy_count": len(old_names),
            "new_proxy_count": len(new_names),
            "added_count": len(added),
            "removed_count": len(removed),
            "added": added[:40],
            "removed": removed[:40],
            "groups": groups,
            "preserved": preserved,
            "has_tun": bool((merged.get("tun") or {}).get("enable")),
            "has_listeners": bool(merged.get("listeners")),
            "controller": merged.get("external-controller", ""),
        },
        "yaml": rendered_yaml,
    }


def _create_backup() -> str:
    bdir = _backups_dir()
    ts = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    name = f"config-{ts}.yaml"
    dst = bdir / name
    if dst.exists():
        name = f"config-{ts}-{secrets.token_hex(2)}.yaml"
        dst = bdir / name
    raw = settings.MIHOMO_CONFIG.read_bytes()
    dst.write_bytes(raw)
    try:
        os.chmod(dst, 0o600)
    except OSError:
        pass
    # Keep last 25 backups
    all_backups = sorted(bdir.glob("config-*.yaml"), key=lambda p: p.stat().st_mtime, reverse=True)
    for stale in all_backups[25:]:
        try:
            stale.unlink()
        except OSError:
            pass
    return name


async def _reload_mihomo(force_restart: bool = False) -> tuple[bool, str]:
    if not force_restart:
        try:
            async with httpx.AsyncClient(timeout=12.0) as client:
                r = await client.put(
                    f"{settings.MIHOMO_API}/configs?force=true",
                    headers=_mihomo_headers(),
                    json={"path": str(settings.MIHOMO_CONFIG)},
                )
                if r.status_code in (200, 204):
                    return True, "Mihomo обновлён без разрыва (hot reload)."
        except Exception:
            pass

    proc = await asyncio.create_subprocess_exec(
        "/etc/init.d/mihomo",
        "restart",
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT,
    )
    out, _ = await asyncio.wait_for(proc.communicate(), timeout=20)
    for _ in range(12):
        await asyncio.sleep(0.5)
        try:
            async with httpx.AsyncClient(timeout=2.0) as client:
                v = await client.get(
                    f"{settings.MIHOMO_API}/version", headers=_mihomo_headers()
                )
                if v.status_code == 200:
                    return True, "Сервис Mihomo перезапущен и отвечает."
        except Exception:
            continue
    return (
        proc.returncode == 0,
        out.decode("utf-8", errors="replace").strip() or "Перезапуск выполнен.",
    )


async def apply_validated_yaml(yaml_text: str, force_restart: bool = False) -> dict[str, Any]:
    valid, check_output = await validate_mihomo_yaml(yaml_text)
    if not valid:
        raise ValueError(f"Конфиг не прошёл проверку mihomo -t:\n{check_output}")

    backup_name = _create_backup()
    tmp = settings.MIHOMO_CONFIG.with_suffix(".yaml.tmp")
    tmp.write_text(yaml_text, encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, settings.MIHOMO_CONFIG)

    reloaded, reload_msg = await _reload_mihomo(force_restart=force_restart)
    return {
        "ok": reloaded,
        "backup": backup_name,
        "message": reload_msg,
        "check_output": check_output,
    }


def list_backups() -> list[dict[str, Any]]:
    bdir = _backups_dir()
    items: list[dict[str, Any]] = []
    for p in sorted(bdir.glob("config-*.yaml"), key=lambda x: x.stat().st_mtime, reverse=True):
        st = p.stat()
        proxy_count = None
        try:
            data = yaml.safe_load(p.read_text(encoding="utf-8", errors="replace"))
            if isinstance(data, dict) and isinstance(data.get("proxies"), list):
                proxy_count = len(data["proxies"])
        except Exception:
            pass
        items.append(
            {
                "name": p.name,
                "size": st.st_size,
                "mtime": int(st.st_mtime),
                "proxy_count": proxy_count,
            }
        )
    return items


async def restore_backup(name: str) -> dict[str, Any]:
    if not BACKUP_NAME_RE.match(name):
        raise ValueError("Недопустимое имя файла бэкапа.")
    target = _backups_dir() / name
    if not target.is_file():
        raise FileNotFoundError("Бэкап не найден.")
    raw = target.read_text(encoding="utf-8", errors="replace")
    return await apply_validated_yaml(raw, force_restart=False)


async def get_vpn_status() -> dict[str, Any]:
    headers = _mihomo_headers()
    result: dict[str, Any] = {
        "online": False,
        "version": "",
        "mode": "rule",
        "tun_enabled": False,
        "connections_count": 0,
        "upload_total": 0,
        "download_total": 0,
        "groups": [],
        "proxies": {},
        "config_meta": {},
    }

    try:
        st = settings.MIHOMO_CONFIG.stat()
        result["config_meta"] = {
            "path": str(settings.MIHOMO_CONFIG),
            "size": st.st_size,
            "mtime": int(st.st_mtime),
        }
    except OSError:
        pass

    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            ver_r, cfg_r, prox_r, conn_r = await asyncio.gather(
                client.get(f"{settings.MIHOMO_API}/version", headers=headers),
                client.get(f"{settings.MIHOMO_API}/configs", headers=headers),
                client.get(f"{settings.MIHOMO_API}/proxies", headers=headers),
                client.get(f"{settings.MIHOMO_API}/connections", headers=headers),
                return_exceptions=True,
            )

        if isinstance(ver_r, httpx.Response) and ver_r.status_code == 200:
            result["online"] = True
            result["version"] = ver_r.json().get("version", "")

        if isinstance(cfg_r, httpx.Response) and cfg_r.status_code == 200:
            c = cfg_r.json()
            result["mode"] = c.get("mode", "rule")
            result["tun_enabled"] = bool((c.get("tun") or {}).get("enable"))

        if isinstance(conn_r, httpx.Response) and conn_r.status_code == 200:
            cj = conn_r.json()
            result["upload_total"] = int(cj.get("uploadTotal") or 0)
            result["download_total"] = int(cj.get("downloadTotal") or 0)
            result["connections_count"] = len(cj.get("connections") or [])

        if isinstance(prox_r, httpx.Response) and prox_r.status_code == 200:
            raw_proxies = prox_r.json().get("proxies") or {}
            # Preserve group order from config.yaml
            group_order: list[str] = []
            try:
                cfg_yaml, _ = _load_current_config()
                group_order = [
                    g.get("name", "")
                    for g in (cfg_yaml.get("proxy-groups") or [])
                    if isinstance(g, dict) and g.get("name")
                ]
            except Exception:
                pass

            groups_map: dict[str, dict[str, Any]] = {}
            proxies_slim: dict[str, dict[str, Any]] = {}

            for name, info in raw_proxies.items():
                if not isinstance(info, dict):
                    continue
                ptype = info.get("type", "")
                history = info.get("history") or []
                last_delay = history[-1].get("delay") if history else None
                proxies_slim[name] = {
                    "name": name,
                    "type": ptype,
                    "alive": info.get("alive", True),
                    "delay": last_delay,
                    "udp": bool(info.get("udp", False)),
                }
                if isinstance(info.get("all"), list) and name != "GLOBAL":
                    groups_map[name] = {
                        "name": name,
                        "type": ptype,
                        "now": info.get("now", ""),
                        "hidden": bool(info.get("hidden", False)),
                        "all": info["all"],
                    }

            ordered_groups: list[dict[str, Any]] = []
            seen: set[str] = set()
            for gname in group_order + list(groups_map.keys()):
                if gname in groups_map and gname not in seen:
                    seen.add(gname)
                    ordered_groups.append(groups_map[gname])

            result["groups"] = ordered_groups
            result["proxies"] = proxies_slim
    except Exception as exc:
        result["error"] = str(exc)

    return result


async def select_proxy(group: str, proxy_name: str) -> dict[str, Any]:
    async with httpx.AsyncClient(timeout=5.0) as client:
        r = await client.put(
            f"{settings.MIHOMO_API}/proxies/{quote(group, safe='')}",
            headers=_mihomo_headers(),
            json={"name": proxy_name},
        )
        if r.status_code not in (200, 204):
            raise ValueError(f"Mihomo вернул {r.status_code}: {r.text}")
    return {"ok": True, "group": group, "proxy": proxy_name}


async def set_mode(mode: str) -> dict[str, Any]:
    mode = mode.lower().strip()
    if mode not in ("rule", "global", "direct"):
        raise ValueError("Режим должен быть rule, global или direct.")
    async with httpx.AsyncClient(timeout=5.0) as client:
        r = await client.patch(
            f"{settings.MIHOMO_API}/configs",
            headers=_mihomo_headers(),
            json={"mode": mode},
        )
        if r.status_code not in (200, 204):
            raise ValueError(f"Mihomo вернул {r.status_code}: {r.text}")
    return {"ok": True, "mode": mode}


async def test_proxy_delays(
    names: list[str],
    url: str = "http://www.gstatic.com/generate_204",
    timeout_ms: int = 4500,
) -> dict[str, int | None]:
    sem = asyncio.Semaphore(10)
    results: dict[str, int | None] = {}

    async with httpx.AsyncClient(timeout=(timeout_ms / 1000.0) + 2.0) as client:
        async def _probe(name: str) -> None:
            if name in BUILTIN_PROXIES:
                results[name] = 0
                return
            async with sem:
                try:
                    r = await client.get(
                        f"{settings.MIHOMO_API}/proxies/{quote(name, safe='')}/delay",
                        headers=_mihomo_headers(),
                        params={"timeout": timeout_ms, "url": url},
                    )
                    if r.status_code == 200:
                        results[name] = int(r.json().get("delay") or 0)
                    else:
                        results[name] = None
                except Exception:
                    results[name] = None

        await asyncio.gather(*(_probe(n) for n in names[:80]))
    return results


def list_subscriptions() -> list[dict[str, Any]]:
    return _load_subscriptions()


def add_subscription(name: str, url: str, mode: str = "smart_merge") -> dict[str, Any]:
    name = name.strip()
    url = url.strip()
    if not name or len(name) > 80:
        raise ValueError("Укажите название подписки (до 80 символов).")
    if not (url.startswith("https://") or url.startswith("http://")):
        raise ValueError("URL подписки должен начинаться с http:// или https://")
    items = _load_subscriptions()
    entry = {
        "id": secrets.token_hex(6),
        "name": name,
        "url": url,
        "mode": mode if mode in ("smart_merge", "proxies_only", "full_replace") else "smart_merge",
        "last_updated": None,
        "last_count": None,
    }
    items.append(entry)
    _save_subscriptions(items)
    return entry


def delete_subscription(sub_id: str) -> bool:
    items = _load_subscriptions()
    new_items = [x for x in items if x.get("id") != sub_id]
    if len(new_items) == len(items):
        return False
    _save_subscriptions(new_items)
    return True


def touch_subscription(sub_id: str, proxy_count: int) -> None:
    items = _load_subscriptions()
    changed = False
    for x in items:
        if x.get("id") == sub_id:
            x["last_updated"] = int(dt.datetime.now().timestamp())
            x["last_count"] = proxy_count
            changed = True
    if changed:
        _save_subscriptions(items)
