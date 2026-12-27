from __future__ import annotations

import asyncio
import json
import os
import re
import subprocess
from pathlib import Path
from typing import Any

from .config import settings

SERVICE_NAME_RE = re.compile(r"^[a-zA-Z0-9._-]+$")
ALLOWED_ACTIONS = {"start", "stop", "restart", "reload", "enable", "disable"}

CURATED_SERVICES: dict[str, dict[str, Any]] = {
    "mihomo": {
        "title": "Mihomo VPN",
        "desc": "Маршрутизация трафика, TUN и прокси-серверы",
        "category": "vpn",
        "port": 9090,
    },
    "gvsrv": {
        "title": "GV.srv Backend",
        "desc": "API этой панели управления сервером",
        "category": "apps",
        "port": 8095,
        "protected": True,
    },
    "gvsrv-tunnel": {
        "title": "GV.srv Tunnel",
        "desc": "Cloudflare Tunnel (gvsrv-api + study + home.detron.ru)",
        "category": "apps",
        "tunnel_file": "/mnt/storage/apps/gvsrv/data/tunnel_url.txt",
        "protected": True,
    },
    "gvstudy": {
        "title": "GV.study",
        "desc": "Личный учебный кабинет ИТМО (study.detron.ru)",
        "category": "apps",
        "port": 8096,
    },
    "gvhome": {
        "title": "GV.home",
        "desc": "Умный дом, Яндекс/Алиса и Wake-on-LAN ПК (home.detron.ru)",
        "category": "apps",
        "port": 8097,
    },
    "ghostlog": {
        "title": "GhostLog",
        "desc": "Архив чатов Telegram Business на FastAPI + SQLite",
        "category": "apps",
        "port": 8081,
    },
    "ghostlog-tunnel": {
        "title": "GhostLog Tunnel",
        "desc": "Cloudflare Quick Tunnel для Mini App GhostLog",
        "category": "apps",
        "tunnel_file": "/mnt/storage/apps/ghostlog/tunnel_url.txt",
    },
    "stasuck": {
        "title": "stasuck Bot",
        "desc": "Telegram AI-бот и встроенный Cloudflare Tunnel",
        "category": "apps",
        "port": 8093,
        "tunnel_file": "/mnt/storage/apps/stasuck/data/tunnel_url.txt",
    },
    "stasuck-llm": {
        "title": "stasuck LLM Bridge",
        "desc": "Локальный прокси-шлюз FreeLLMAPI (Node.js)",
        "category": "apps",
        "port": 31415,
    },
    "filebrowser": {
        "title": "FileBrowser",
        "desc": "Веб-доступ к файлам /mnt/storage",
        "category": "apps",
        "port": 8088,
    },
    "ttyd": {
        "title": "ttyd",
        "desc": "Локальный веб-терминал на br-lan:7681",
        "category": "apps",
        "port": 7681,
    },
    "ksmbd": {
        "title": "SMB / Samba (ksmbd)",
        "desc": "Сетевая шара /mnt/storage/shared",
        "category": "apps",
        "port": 445,
    },
    "dnsmasq": {
        "title": "Dnsmasq",
        "desc": "DNS и DHCP сервер локальной сети",
        "category": "network",
        "port": 53,
    },
    "network": {
        "title": "Network",
        "desc": "Сетевые интерфейсы WAN / LAN",
        "category": "network",
        "protected": True,
    },
    "firewall": {
        "title": "Firewall (nftables)",
        "desc": "Межсетевой экран и NAT",
        "category": "network",
    },
    "sqm": {
        "title": "SQM QoS",
        "desc": "Управление очередями и буферизацией",
        "category": "network",
    },
    "uhttpd": {
        "title": "LuCI (uHTTPd)",
        "desc": "Стандартный веб-интерфейс OpenWrt",
        "category": "system",
        "port": 80,
    },
    "dropbear": {
        "title": "Dropbear SSH",
        "desc": "SSH-сервер на 192.168.1.1:22",
        "category": "system",
        "port": 22,
        "protected": True,
    },
    "cron": {
        "title": "Cron",
        "desc": "Планировщик задач",
        "category": "system",
    },
    "sing-box": {
        "title": "sing-box",
        "desc": "Альтернативное ядро прокси",
        "category": "vpn",
    },
}


def _read_tunnel_file(path: str | Path) -> str:
    try:
        p = Path(path)
        if p.is_file():
            val = p.read_text(encoding="utf-8", errors="replace").strip()
            if val.startswith("https://"):
                return val.rstrip("/")
    except OSError:
        pass
    return ""


def _read_pid_rss(pid: int) -> int:
    try:
        for line in Path(f"/proc/{pid}/status").read_text(
            encoding="utf-8", errors="replace"
        ).splitlines():
            if line.startswith("VmRSS:"):
                parts = line.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    return int(parts[1]) * 1024
    except OSError:
        pass
    return 0


def _ubus_services() -> dict[str, Any]:
    try:
        res = subprocess.run(
            ["ubus", "call", "service", "list"],
            capture_output=True,
            text=True,
            timeout=4,
        )
        if res.returncode == 0 and res.stdout.strip():
            return json.loads(res.stdout)
    except Exception:
        pass
    return {}


def _enabled_services() -> set[str]:
    enabled: set[str] = set()
    rc_dir = Path("/etc/rc.d")
    if rc_dir.is_dir():
        for link in rc_dir.glob("S*"):
            m = re.match(r"^S\d+(.+)$", link.name)
            if m:
                enabled.add(m.group(1))
    return enabled


def list_services(include_all: bool = False) -> list[dict[str, Any]]:
    init_dir = Path("/etc/init.d")
    if not init_dir.is_dir():
        return []

    ubus_data = _ubus_services()
    enabled_set = _enabled_services()
    available = {
        p.name
        for p in init_dir.iterdir()
        if p.is_file() and os.access(p, os.X_OK) and SERVICE_NAME_RE.match(p.name)
    }

    names: list[str] = []
    for key in CURATED_SERVICES:
        if key in available:
            names.append(key)
    if include_all:
        for name in sorted(available):
            if name not in CURATED_SERVICES:
                names.append(name)

    items: list[dict[str, Any]] = []
    for name in names:
        meta = CURATED_SERVICES.get(name, {})
        svc_ubus = ubus_data.get(name, {})
        instances = svc_ubus.get("instances", {}) if isinstance(svc_ubus, dict) else {}
        pids: list[int] = []
        running = False
        for inst in instances.values():
            if isinstance(inst, dict) and inst.get("running"):
                running = True
                if isinstance(inst.get("pid"), int):
                    pids.append(inst["pid"])

        # Some services like firewall/network don't keep a daemon running in ubus
        rss = sum(_read_pid_rss(pid) for pid in pids)
        tunnel_url = ""
        if meta.get("tunnel_file"):
            tunnel_url = _read_tunnel_file(meta["tunnel_file"])

        items.append(
            {
                "name": name,
                "title": meta.get("title", name),
                "desc": meta.get("desc", "Системный сервис OpenWrt"),
                "category": meta.get("category", "system"),
                "curated": name in CURATED_SERVICES,
                "running": running,
                "enabled": name in enabled_set,
                "pids": pids,
                "rss_bytes": rss,
                "port": meta.get("port"),
                "tunnel_url": tunnel_url,
                "protected": bool(meta.get("protected", False)),
            }
        )
    return items


def get_active_tunnels() -> list[dict[str, Any]]:
    tunnels = [
        {
            "id": "gvsrv",
            "title": "GV.srv Панель",
            "service": "gvsrv-tunnel",
            "local_port": settings.PORT,
            "url": settings.get_tunnel_url(),
            "public_domain": "https://gvsrv.detron.ru",
            "gist_id": settings.GIST_ID,
        },
        {
            "id": "gvstudy",
            "title": "GV.study Учёба",
            "service": "gvstudy",
            "local_port": 8096,
            "url": "https://study.detron.ru",
            "public_domain": "https://study.detron.ru",
            "gist_id": "",
        },
        {
            "id": "gvhome",
            "title": "GV.home Умный дом",
            "service": "gvhome",
            "local_port": 8097,
            "url": "https://home.detron.ru",
            "public_domain": "https://home.detron.ru",
            "gist_id": "",
        },
        {
            "id": "ghostlog",
            "title": "GhostLog",
            "service": "ghostlog-tunnel",
            "local_port": 8081,
            "url": _read_tunnel_file("/mnt/storage/apps/ghostlog/tunnel_url.txt"),
            "public_domain": "",
            "gist_id": "",
        },
        {
            "id": "stasuck",
            "title": "stasuck Bot",
            "service": "stasuck",
            "local_port": 8093,
            "url": _read_tunnel_file("/mnt/storage/apps/stasuck/data/tunnel_url.txt"),
            "public_domain": "",
            "gist_id": "",
        },
    ]
    return tunnels


async def run_service_action(name: str, action: str) -> dict[str, Any]:
    if not SERVICE_NAME_RE.match(name):
        raise ValueError("Недопустимое имя сервиса.")
    if action not in ALLOWED_ACTIONS:
        raise ValueError("Недопустимое действие.")
    script = Path("/etc/init.d") / name
    if not script.is_file() or not os.access(script, os.X_OK):
        raise FileNotFoundError(f"Сервис {name} не найден.")

    # Self-restart or tunnel-restart must be scheduled briefly in background so the HTTP response returns first
    if name in ("gvsrv", "gvsrv-tunnel", "network") and action in ("restart", "stop"):
        async def _delayed() -> None:
            await asyncio.sleep(0.8)
            proc = await asyncio.create_subprocess_exec(
                str(script),
                action,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
            )
            await proc.wait()

        asyncio.create_task(_delayed())
        return {
            "ok": True,
            "service": name,
            "action": action,
            "scheduled": True,
            "output": f"Команда {action} для {name} поставлена в очередь.",
        }

    proc = await asyncio.create_subprocess_exec(
        str(script),
        action,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT,
    )
    try:
        out_b, _ = await asyncio.wait_for(proc.communicate(), timeout=25)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        return {
            "ok": False,
            "service": name,
            "action": action,
            "code": -1,
            "output": "Превышено время ожидания выполнения команды (25с).",
        }
    output = out_b.decode("utf-8", errors="replace").strip()
    return {
        "ok": proc.returncode == 0,
        "service": name,
        "action": action,
        "code": proc.returncode,
        "output": output or "Выполнено успешно.",
    }
