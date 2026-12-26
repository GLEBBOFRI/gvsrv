from __future__ import annotations

import asyncio
import os
import platform
import pwd
import re
import socket
import subprocess
import time
from collections import deque
from pathlib import Path
from typing import Any


def _read_text(path: str | Path) -> str:
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return ""


def _parse_openwrt_release() -> dict[str, str]:
    info: dict[str, str] = {}
    for line in _read_text("/etc/openwrt_release").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            info[k.strip()] = v.strip().strip("'\"")
    return info


def _read_cpu_model() -> tuple[str, int]:
    model = ""
    cores = 0
    for line in _read_text("/proc/cpuinfo").splitlines():
        if line.startswith("processor"):
            cores += 1
        elif not model and line.lower().startswith("model name"):
            model = line.split(":", 1)[1].strip()
    return model or platform.processor() or platform.machine(), cores or (os.cpu_count() or 1)


def _read_proc_stat() -> dict[str, tuple[int, int]]:
    out: dict[str, tuple[int, int]] = {}
    for line in _read_text("/proc/stat").splitlines():
        if not line.startswith("cpu"):
            break
        parts = line.split()
        name = parts[0]
        nums = [int(x) for x in parts[1:] if x.isdigit()]
        if len(nums) >= 4:
            idle = nums[3] + (nums[4] if len(nums) > 4 else 0)
            total = sum(nums)
            out[name] = (idle, total)
    return out


def _read_meminfo() -> dict[str, int]:
    vals: dict[str, int] = {}
    for line in _read_text("/proc/meminfo").splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[1].isdigit():
            vals[parts[0].rstrip(":")] = int(parts[1]) * 1024
    total = vals.get("MemTotal", 0)
    available = vals.get("MemAvailable", vals.get("MemFree", 0))
    used = max(0, total - available)
    swap_total = vals.get("SwapTotal", 0)
    swap_free = vals.get("SwapFree", 0)
    return {
        "total": total,
        "used": used,
        "available": available,
        "free": vals.get("MemFree", 0),
        "buffers": vals.get("Buffers", 0),
        "cached": vals.get("Cached", 0),
        "percent": round((used / total) * 100, 1) if total > 0 else 0.0,
        "swap_total": swap_total,
        "swap_used": max(0, swap_total - swap_free),
        "swap_percent": round(((swap_total - swap_free) / swap_total) * 100, 1)
        if swap_total > 0
        else 0.0,
    }


def _read_temperatures() -> list[dict[str, Any]]:
    sensors: list[dict[str, Any]] = []
    seen: set[str] = set()

    hwmon_root = Path("/sys/class/hwmon")
    if hwmon_root.is_dir():
        for h in sorted(hwmon_root.iterdir()):
            name = _read_text(h / "name") or h.name
            for temp_file in sorted(h.glob("temp*_input")):
                raw = _read_text(temp_file)
                if not raw:
                    continue
                try:
                    c = round(int(raw) / 1000.0, 1)
                except ValueError:
                    continue
                label_file = temp_file.with_name(
                    temp_file.name.replace("_input", "_label")
                )
                label = _read_text(label_file)
                display = f"{name} · {label}" if label else name
                if display in seen:
                    continue
                seen.add(display)
                sensors.append({"name": display, "key": name, "celsius": c})

    if not sensors:
        tz_root = Path("/sys/class/thermal")
        if tz_root.is_dir():
            for z in sorted(tz_root.glob("thermal_zone*")):
                raw = _read_text(z / "temp")
                if not raw:
                    continue
                try:
                    c = round(int(raw) / 1000.0, 1)
                except ValueError:
                    continue
                label = _read_text(z / "type") or z.name
                sensors.append({"name": label, "key": label, "celsius": c})

    # Prefer CPU sensor (k10temp / coretemp) first
    sensors.sort(key=lambda s: (0 if "temp" in s["key"].lower() else 1, s["name"]))
    return sensors


def _read_disks() -> list[dict[str, Any]]:
    mounts_to_check = [
        ("/", "Система (rootfs)"),
        ("/mnt/storage", "Хранилище (/mnt/storage)"),
        ("/tmp", "Временные (tmpfs)"),
        ("/boot", "Загрузка (/boot)"),
    ]
    disks: list[dict[str, Any]] = []
    seen_devs: set[int] = set()
    for mount, label in mounts_to_check:
        p = Path(mount)
        if not p.exists():
            continue
        try:
            st = os.stat(mount)
            if st.st_dev in seen_devs and mount != "/":
                continue
            seen_devs.add(st.st_dev)
            vfs = os.statvfs(mount)
            total = vfs.f_blocks * vfs.f_frsize
            avail = vfs.f_bavail * vfs.f_frsize
            free = vfs.f_bfree * vfs.f_frsize
            used = max(0, total - free)
            pct = round((used / total) * 100, 1) if total > 0 else 0.0
            disks.append(
                {
                    "mount": mount,
                    "label": label,
                    "total": total,
                    "used": used,
                    "available": avail,
                    "percent": pct,
                }
            )
        except OSError:
            continue
    return disks


def _read_net_dev() -> dict[str, dict[str, int]]:
    stats: dict[str, dict[str, int]] = {}
    for line in _read_text("/proc/net/dev").splitlines()[2:]:
        if ":" not in line:
            continue
        iface, rest = line.split(":", 1)
        iface = iface.strip()
        cols = rest.split()
        if len(cols) >= 16:
            stats[iface] = {
                "rx_bytes": int(cols[0]),
                "rx_packets": int(cols[1]),
                "rx_errors": int(cols[2]) + int(cols[3]),
                "tx_bytes": int(cols[8]),
                "tx_packets": int(cols[9]),
                "tx_errors": int(cols[10]) + int(cols[11]),
            }
    return stats


def _read_ip_brief() -> dict[str, dict[str, Any]]:
    info: dict[str, dict[str, Any]] = {}
    try:
        res = subprocess.run(
            ["ip", "-br", "addr"],
            capture_output=True,
            text=True,
            timeout=3,
        )
        for line in res.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 2:
                name = parts[0].split("@")[0]
                state = parts[1]
                addrs = parts[2:]
                ipv4 = [a for a in addrs if "." in a and ":" not in a]
                ipv6 = [a for a in addrs if ":" in a and not a.startswith("fe80:")]
                info[name] = {"state": state, "ipv4": ipv4, "ipv6": ipv6}
    except Exception:
        pass
    return info


def _read_uptime_and_load() -> tuple[float, list[float]]:
    uptime = 0.0
    raw_up = _read_text("/proc/uptime").split()
    if raw_up:
        try:
            uptime = float(raw_up[0])
        except ValueError:
            pass
    load = [0.0, 0.0, 0.0]
    raw_ld = _read_text("/proc/loadavg").split()
    if len(raw_ld) >= 3:
        try:
            load = [float(raw_ld[0]), float(raw_ld[1]), float(raw_ld[2])]
        except ValueError:
            pass
    return uptime, load


def get_top_processes(limit: int = 25) -> list[dict[str, Any]]:
    proc_root = Path("/proc")
    if not proc_root.is_dir():
        return []
    uid_cache: dict[int, str] = {}
    rows: list[dict[str, Any]] = []
    for entry in proc_root.iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        status_txt = _read_text(entry / "status")
        if not status_txt:
            continue
        name = ""
        state = ""
        rss_kb = 0
        uid = -1
        for line in status_txt.splitlines():
            if line.startswith("Name:"):
                name = line.split(":", 1)[1].strip()
            elif line.startswith("State:"):
                state = line.split(":", 1)[1].strip().split()[0]
            elif line.startswith("VmRSS:"):
                parts = line.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    rss_kb = int(parts[1])
            elif line.startswith("Uid:"):
                parts = line.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    uid = int(parts[1])
        if uid >= 0:
            if uid not in uid_cache:
                try:
                    uid_cache[uid] = pwd.getpwuid(uid).pw_name
                except KeyError:
                    uid_cache[uid] = str(uid)
            user = uid_cache[uid]
        else:
            user = "?"
        try:
            cmdline_raw = (entry / "cmdline").read_bytes()
            cmdline = (
                cmdline_raw.replace(b"\x00", b" ")
                .decode("utf-8", errors="replace")
                .strip()
            )
        except OSError:
            cmdline = ""
        if not cmdline:
            cmdline = f"[{name}]"
        rows.append(
            {
                "pid": pid,
                "user": user,
                "name": name,
                "state": state,
                "rss_bytes": rss_kb * 1024,
                "cmd": cmdline[:180],
            }
        )
    rows.sort(key=lambda r: r["rss_bytes"], reverse=True)
    return rows[:limit]


def get_lan_clients() -> list[dict[str, Any]]:
    leases: dict[str, dict[str, Any]] = {}
    now = int(time.time())
    for line in _read_text("/tmp/dhcp.leases").splitlines():
        parts = line.split()
        if len(parts) >= 4:
            exp, mac, ip, host = parts[0], parts[1].lower(), parts[2], parts[3]
            leases[ip] = {
                "ip": ip,
                "mac": mac,
                "hostname": "" if host == "*" else host,
                "lease_expires_in": max(0, int(exp) - now) if exp.isdigit() else None,
                "interface": "br-lan",
                "state": "LEASE",
            }

    try:
        res = subprocess.run(
            ["ip", "neigh", "show"],
            capture_output=True,
            text=True,
            timeout=3,
        )
        for line in res.stdout.splitlines():
            parts = line.split()
            if len(parts) < 4:
                continue
            ip = parts[0]
            if ":" in ip:
                continue  # Keep clean IPv4 table
            dev = ""
            mac = ""
            state = parts[-1]
            if "dev" in parts:
                idx = parts.index("dev")
                if idx + 1 < len(parts):
                    dev = parts[idx + 1]
            if "lladdr" in parts:
                idx = parts.index("lladdr")
                if idx + 1 < len(parts):
                    mac = parts[idx + 1].lower()
            if state == "FAILED" and ip not in leases:
                continue
            if ip in leases:
                leases[ip]["state"] = state
                if dev:
                    leases[ip]["interface"] = dev
                if mac and not leases[ip]["mac"]:
                    leases[ip]["mac"] = mac
            else:
                leases[ip] = {
                    "ip": ip,
                    "mac": mac,
                    "hostname": "",
                    "lease_expires_in": None,
                    "interface": dev or "lan",
                    "state": state,
                }
    except Exception:
        pass

    state_rank = {"REACHABLE": 0, "DELAY": 1, "PROBE": 2, "STALE": 3, "LEASE": 4, "FAILED": 5}
    clients = list(leases.values())
    clients.sort(
        key=lambda c: (
            state_rank.get(c["state"], 9),
            [int(x) if x.isdigit() else 0 for x in c["ip"].split(".")],
        )
    )
    return clients


class TelemetryCollector:
    def __init__(self) -> None:
        self._task: asyncio.Task | None = None
        self._prev_cpu: dict[str, tuple[int, int]] = {}
        self._prev_net: dict[str, dict[str, int]] = {}
        self._prev_ts: float = 0.0

        self.cpu_total: float = 0.0
        self.cpu_cores: list[float] = []
        self.net_rates: dict[str, dict[str, float]] = {}
        self.history: deque[dict[str, Any]] = deque(maxlen=60)

        self._release = _parse_openwrt_release()
        self._cpu_model, self._cpu_count = _read_cpu_model()
        self._wan_iface = self._detect_wan_iface()

    @staticmethod
    def _detect_wan_iface() -> str:
        try:
            res = subprocess.run(
                ["ip", "route", "show", "default"],
                capture_output=True,
                text=True,
                timeout=3,
            )
            m = re.search(r"\bdev\s+(\S+)", res.stdout)
            if m:
                return m.group(1)
        except Exception:
            pass
        return "eth1"

    def start(self) -> None:
        if self._task is None or self._task.done():
            self._task = asyncio.create_task(self._loop())

    async def stop(self) -> None:
        if self._task and not self._task.done():
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass

    def _sample_once(self) -> None:
        now = time.time()
        cur_cpu = _read_proc_stat()
        cur_net = _read_net_dev()

        if self._prev_cpu:
            if "cpu" in cur_cpu and "cpu" in self._prev_cpu:
                di = cur_cpu["cpu"][0] - self._prev_cpu["cpu"][0]
                dt = cur_cpu["cpu"][1] - self._prev_cpu["cpu"][1]
                self.cpu_total = round(max(0.0, min(100.0, (1.0 - di / dt) * 100.0)), 1) if dt > 0 else 0.0

            cores: list[float] = []
            for k in sorted(
                (k for k in cur_cpu if k != "cpu" and k[3:].isdigit()),
                key=lambda x: int(x[3:]),
            ):
                if k in self._prev_cpu:
                    di = cur_cpu[k][0] - self._prev_cpu[k][0]
                    dt = cur_cpu[k][1] - self._prev_cpu[k][1]
                    pct = round(max(0.0, min(100.0, (1.0 - di / dt) * 100.0)), 1) if dt > 0 else 0.0
                    cores.append(pct)
            self.cpu_cores = cores

        dt_sec = max(0.2, now - self._prev_ts) if self._prev_ts else 0.0
        if self._prev_net and dt_sec > 0:
            rates: dict[str, dict[str, float]] = {}
            for iface, st in cur_net.items():
                prev = self._prev_net.get(iface)
                if prev:
                    rx_bps = max(0.0, (st["rx_bytes"] - prev["rx_bytes"]) / dt_sec)
                    tx_bps = max(0.0, (st["tx_bytes"] - prev["tx_bytes"]) / dt_sec)
                    rates[iface] = {"rx_bps": round(rx_bps, 1), "tx_bps": round(tx_bps, 1)}
            self.net_rates = rates

        self._prev_cpu = cur_cpu
        self._prev_net = cur_net
        self._prev_ts = now

        mem = _read_meminfo()
        wan_rate = self.net_rates.get(self._wan_iface) or self.net_rates.get("eth1") or {"rx_bps": 0.0, "tx_bps": 0.0}
        self.history.append(
            {
                "ts": int(now),
                "cpu": self.cpu_total,
                "mem": mem["percent"],
                "rx_bps": wan_rate["rx_bps"],
                "tx_bps": wan_rate["tx_bps"],
            }
        )

    async def _loop(self) -> None:
        self._sample_once()
        await asyncio.sleep(0.6)
        self._sample_once()
        while True:
            await asyncio.sleep(2.0)
            try:
                self._sample_once()
            except Exception:
                pass

    def get_overview(self) -> dict[str, Any]:
        if not self._prev_ts:
            self._sample_once()
        uptime, load = _read_uptime_and_load()
        mem = _read_meminfo()
        temps = _read_temperatures()
        disks = _read_disks()
        net_dev = _read_net_dev()
        ip_brief = _read_ip_brief()

        interfaces: list[dict[str, Any]] = []
        ordered = [self._wan_iface, "br-lan", "Meta", "eth0", "eth1"]
        seen: set[str] = set()
        for iface in ordered + list(net_dev.keys()):
            if iface in seen or iface == "lo" or iface not in net_dev:
                continue
            seen.add(iface)
            brief = ip_brief.get(iface, {})
            rate = self.net_rates.get(iface, {"rx_bps": 0.0, "tx_bps": 0.0})
            role = (
                "WAN"
                if iface == self._wan_iface
                else "LAN"
                if iface == "br-lan"
                else "VPN TUN"
                if iface.lower() == "meta"
                else "NIC"
            )
            interfaces.append(
                {
                    "name": iface,
                    "role": role,
                    "state": brief.get("state", "UNKNOWN"),
                    "ipv4": brief.get("ipv4", []),
                    "ipv6": brief.get("ipv6", []),
                    "rx_bytes": net_dev[iface]["rx_bytes"],
                    "tx_bytes": net_dev[iface]["tx_bytes"],
                    "rx_errors": net_dev[iface]["rx_errors"],
                    "tx_errors": net_dev[iface]["tx_errors"],
                    "rx_bps": rate["rx_bps"],
                    "tx_bps": rate["tx_bps"],
                }
            )

        return {
            "host": {
                "hostname": socket.gethostname(),
                "os": self._release.get("DISTRIB_DESCRIPTION", platform.platform()),
                "release": self._release.get("DISTRIB_RELEASE", ""),
                "arch": self._release.get("DISTRIB_ARCH", platform.machine()),
                "kernel": platform.release(),
                "cpu_model": self._cpu_model,
                "cpu_cores_count": self._cpu_count,
                "uptime": int(uptime),
                "server_time": int(time.time()),
            },
            "cpu": {
                "percent": self.cpu_total,
                "cores": self.cpu_cores,
                "load": load,
            },
            "memory": mem,
            "temperatures": temps,
            "disks": disks,
            "interfaces": interfaces,
            "wan_iface": self._wan_iface,
            "history": list(self.history),
        }


telemetry = TelemetryCollector()
