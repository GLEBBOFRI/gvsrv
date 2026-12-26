from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

from .config import settings

SOURCES = {
    "system": "Системный журнал (logread)",
    "mihomo": "Mihomo VPN",
    "gvsrv": "GV.srv и туннель",
    "ghostlog": "GhostLog",
    "stasuck": "stasuck Bot",
    "kernel": "Ядро Linux (dmesg)",
}


def _tail_file(path: Path, lines: int) -> list[str]:
    if not path.is_file():
        return []
    try:
        content = path.read_text(encoding="utf-8", errors="replace").splitlines()
        return content[-lines:]
    except OSError:
        return []


async def _run_cmd(cmd: list[str], timeout: float = 6.0) -> list[str]:
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        return out.decode("utf-8", errors="replace").splitlines()
    except Exception as exc:
        return [f"[log error] {exc}"]


async def read_logs(
    source: str = "system",
    limit: int = 200,
    query: str = "",
) -> dict[str, Any]:
    limit = max(20, min(limit, 1500))
    if source not in SOURCES:
        source = "system"

    lines: list[str] = []
    if source == "kernel":
        raw = await _run_cmd(["dmesg"])
        lines = raw[-limit:]
    elif source == "gvsrv":
        watchdog_log = _tail_file(settings.DATA_DIR / "tunnel_watchdog.log", limit)
        sys_raw = await _run_cmd(["logread", "-l", str(max(400, limit * 2))])
        sys_gvsrv = [l for l in sys_raw if "gvsrv" in l.lower()]
        lines = (sys_gvsrv + watchdog_log)[-limit:]
    elif source == "ghostlog":
        sys_raw = await _run_cmd(["logread", "-l", str(max(500, limit * 3))])
        sys_gl = [l for l in sys_raw if "ghostlog" in l.lower() or "8081" in l]
        tun_gl = _tail_file(Path("/mnt/storage/apps/ghostlog/tunnel.log"), 60)
        lines = (sys_gl + (["--- tunnel.log ---"] + tun_gl if tun_gl else []))[-limit:]
    elif source == "stasuck":
        sys_raw = await _run_cmd(["logread", "-l", str(max(500, limit * 3))])
        lines = [
            l for l in sys_raw if "stasuck" in l.lower() or "stasllm" in l.lower()
        ][-limit:]
    elif source == "mihomo":
        sys_raw = await _run_cmd(["logread", "-l", str(max(600, limit * 3))])
        lines = [l for l in sys_raw if "mihomo" in l.lower()][-limit:]
    else:
        lines = await _run_cmd(["logread", "-l", str(limit)])

    q = query.strip().lower()
    if q:
        lines = [l for l in lines if q in l.lower()]

    return {
        "source": source,
        "title": SOURCES[source],
        "count": len(lines),
        "lines": lines,
    }
