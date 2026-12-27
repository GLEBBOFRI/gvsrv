#!/usr/bin/env python3
"""Cloudflare Tunnel watchdog: supports Named Tunnel (HTTP/2, low latency) and Quick Tunnel fallback."""

from __future__ import annotations

import datetime as dt
import json
import os
import re
import signal
import socket
import subprocess
import threading
import time
import urllib.request
from pathlib import Path

from dotenv import load_dotenv

BACKEND_DIR = Path(__file__).resolve().parent
ENV_FILE = BACKEND_DIR / ".env"
if ENV_FILE.is_file():
    load_dotenv(ENV_FILE, override=False)

DATA_DIR = Path(os.getenv("DATA_DIR", str(BACKEND_DIR / "data")))
DATA_DIR.mkdir(parents=True, exist_ok=True)

PORT = int(os.getenv("PORT", "8095"))
TARGET_URL = f"http://127.0.0.1:{PORT}"
TUNNEL_URL_FILE = Path(os.getenv("TUNNEL_URL_FILE", str(DATA_DIR / "tunnel_url.txt")))
TUNNEL_TOKEN_FILE = Path(
    os.getenv("TUNNEL_TOKEN_FILE", str(DATA_DIR / "tunnel.token"))
)
PUBLIC_API_URL = os.getenv("PUBLIC_API_URL", "").strip().rstrip("/")
CF_PROTOCOL = os.getenv("CF_PROTOCOL", "http2").strip() or "http2"
LOG_FILE = DATA_DIR / "tunnel_watchdog.log"

GIST_ID = os.getenv("GIST_ID", "").strip()
GIST_FILENAME = os.getenv("GIST_FILENAME", "gvsrv-endpoint.json").strip() or "gvsrv-endpoint.json"
GITHUB_TOKEN = os.getenv("GITHUB_TOKEN", "").strip()
TG_BOT_TOKEN = os.getenv("TG_BOT_TOKEN", "").strip()
TG_OWNER_ID = os.getenv("TG_OWNER_ID", "").strip()

HEALTH_INTERVAL = 45
MAX_FAILED_CHECKS = 3
URL_RE = re.compile(r"https://[a-zA-Z0-9-]+\.trycloudflare\.com")

_stop_event = threading.Event()
_rotate_event = threading.Event()


def log(msg: str) -> None:
    ts = dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    line = f"[{ts}] [gvsrv-tunnel] {msg}"
    print(line, flush=True)
    try:
        if LOG_FILE.exists() and LOG_FILE.stat().st_size > 512 * 1024:
            tail = LOG_FILE.read_text(encoding="utf-8", errors="replace").splitlines()[-400:]
            LOG_FILE.write_text("\n".join(tail) + "\n", encoding="utf-8")
        with LOG_FILE.open("a", encoding="utf-8") as f:
            f.write(line + "\n")
    except OSError:
        pass


def find_cloudflared() -> str:
    for candidate in (
        os.getenv("CLOUDFLARED", ""),
        "/mnt/storage/tools/cloudflared",
        "/usr/bin/cloudflared",
        "/usr/local/bin/cloudflared",
    ):
        if candidate and Path(candidate).is_file() and os.access(candidate, os.X_OK):
            return candidate
    return "cloudflared"


def http_health(url: str, timeout: float = 12.0) -> bool:
    try:
        req = urllib.request.Request(
            f"{url.rstrip('/')}/api/health",
            headers={"User-Agent": "gvsrv-watchdog/2.0"},
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status != 200:
                return False
            data = json.loads(resp.read().decode("utf-8"))
            return bool(data.get("ok"))
    except Exception:
        return False


def update_gist(tunnel_url: str) -> bool:
    if not GIST_ID or not GITHUB_TOKEN:
        return False
    payload_content = json.dumps(
        {
            "url": tunnel_url,
            "updated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "status": "online",
            "host": socket.gethostname(),
        },
        ensure_ascii=False,
        indent=2,
    )
    body = json.dumps(
        {"files": {GIST_FILENAME: {"content": payload_content}}}
    ).encode("utf-8")

    for attempt in range(1, 5):
        try:
            req = urllib.request.Request(
                f"https://api.github.com/gists/{GIST_ID}",
                data=body,
                headers={
                    "Authorization": f"Bearer {GITHUB_TOKEN}",
                    "Accept": "application/vnd.github+json",
                    "Content-Type": "application/json",
                    "User-Agent": "gvsrv-watchdog/2.0",
                    "X-GitHub-Api-Version": "2022-11-28",
                },
                method="PATCH",
            )
            with urllib.request.urlopen(req, timeout=20) as resp:
                if 200 <= resp.status < 300:
                    log(f"Synced tunnel URL to GitHub Gist {GIST_ID}: {tunnel_url}")
                    return True
        except Exception as exc:
            log(f"Gist sync attempt {attempt}/4 failed: {exc}")
            time.sleep(min(15, attempt * 3))
    return False


def notify_telegram(tunnel_url: str) -> None:
    if not TG_BOT_TOKEN or not TG_OWNER_ID:
        return
    try:
        payload = json.dumps(
            {
                "chat_id": int(TG_OWNER_ID),
                "text": (
                    f"⚡️ <b>GV.srv туннель активен</b>\n"
                    f"🌐 Панель: https://gvsrv.detron.ru\n"
                    f"🔗 API: <code>{tunnel_url}</code>"
                ),
                "parse_mode": "HTML",
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            f"https://api.telegram.org/bot{TG_BOT_TOKEN}/sendMessage",
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=15):
            pass
    except Exception as exc:
        log(f"Telegram notify error: {exc}")


def write_tunnel_file(tunnel_url: str) -> None:
    TUNNEL_URL_FILE.parent.mkdir(parents=True, exist_ok=True)
    tmp = TUNNEL_URL_FILE.with_suffix(".tmp")
    tmp.write_text(tunnel_url + "\n", encoding="utf-8")
    os.replace(tmp, TUNNEL_URL_FILE)


def cf_ready(metrics_addr: str = "127.0.0.1:20249") -> int:
    try:
        req = urllib.request.Request(f"http://{metrics_addr}/ready")
        with urllib.request.urlopen(req, timeout=4.0) as resp:
            if resp.status != 200:
                return 0
            data = json.loads(resp.read().decode("utf-8"))
            return int(data.get("readyConnections") or 0)
    except Exception:
        return 0


def _cleanup_stale_gvsrv_cloudflared(metrics_addr: str) -> None:
    """Terminate only an orphaned cloudflared owned by gvsrv (matching our metrics addr & token file)."""
    token_marker = str(TUNNEL_TOKEN_FILE)
    proc_root = Path("/proc")
    if not proc_root.is_dir():
        return
    stale_pids: list[int] = []
    for entry in proc_root.iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        if pid == os.getpid():
            continue
        try:
            raw = (entry / "cmdline").read_bytes()
        except OSError:
            continue
        if not raw:
            continue
        cmdline = raw.replace(b"\x00", b" ").decode("utf-8", errors="ignore")
        if "cloudflared" in cmdline and metrics_addr in cmdline and token_marker in cmdline:
            stale_pids.append(pid)
    for pid in stale_pids:
        log(f"Stopping orphaned gvsrv cloudflared pid={pid} holding {metrics_addr}")
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            pass
    if stale_pids:
        deadline = time.time() + 4.0
        while time.time() < deadline:
            alive = [p for p in stale_pids if (proc_root / str(p)).exists()]
            if not alive:
                break
            time.sleep(0.2)
        for pid in stale_pids:
            if (proc_root / str(pid)).exists():
                try:
                    os.kill(pid, signal.SIGKILL)
                except OSError:
                    pass
        time.sleep(0.2)


def run_named_once(cf_bin: str) -> None:
    """Run persistent Cloudflare Named Tunnel (serves gvsrv-api.detron.ru + study.detron.ru)."""
    api_url = PUBLIC_API_URL or "https://gvsrv-api.detron.ru"
    metrics_addr = "127.0.0.1:20249"
    _cleanup_stale_gvsrv_cloudflared(metrics_addr)
    cmd = [
        cf_bin,
        "tunnel",
        "--no-autoupdate",
        "--protocol",
        CF_PROTOCOL,
        "--edge-ip-version",
        "4",
        "--metrics",
        metrics_addr,
        "run",
        "--token-file",
        str(TUNNEL_TOKEN_FILE),
    ]
    log(f"Starting Named Cloudflare Tunnel (protocol={CF_PROTOCOL}) -> {api_url}")
    env = os.environ.copy()
    env.setdefault("GOMEMLIMIT", "64MiB")
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
        env=env,
    )

    write_tunnel_file(api_url)
    synced = False

    def _drain() -> None:
        assert proc.stdout is not None
        for raw_line in proc.stdout:
            if "Registered tunnel connection" in raw_line or "ERR" in raw_line or "Updated to new configuration" in raw_line:
                log(raw_line.strip()[:260])

    reader = threading.Thread(target=_drain, daemon=True)
    reader.start()

    start_ts = time.time()
    last_check = time.time()
    failed_checks = 0
    try:
        while proc.poll() is None and not _stop_event.is_set() and not _rotate_event.is_set():
            _stop_event.wait(1.0)
            if _stop_event.is_set() or _rotate_event.is_set():
                break
            now = time.time()
            if not synced and now - start_ts >= 6:
                synced = update_gist(api_url)
            if now - last_check >= HEALTH_INTERVAL:
                last_check = now
                conns = cf_ready(metrics_addr)
                if conns >= 1:
                    if failed_checks > 0:
                        log(f"Named tunnel recovered ({conns} active connections).")
                    failed_checks = 0
                else:
                    failed_checks += 1
                    log(f"Named tunnel readyConnections=0 ({failed_checks}/{MAX_FAILED_CHECKS}).")
                    if failed_checks >= MAX_FAILED_CHECKS:
                        log("Named tunnel lost all edge connections; restarting cloudflared...")
                        break
    finally:
        if _rotate_event.is_set():
            log("Manual tunnel restart requested.")
            _rotate_event.clear()
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3.5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        reader.join(timeout=2)


def run_quick_once(cf_bin: str) -> None:
    log(f"Starting Quick Tunnel (protocol={CF_PROTOCOL}) -> {TARGET_URL}")
    proc = subprocess.Popen(
        [
            cf_bin,
            "tunnel",
            "--no-autoupdate",
            "--protocol",
            CF_PROTOCOL,
            "--edge-ip-version",
            "4",
            "--url",
            TARGET_URL,
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
    )

    state = {"url": "", "synced": False}
    lock = threading.Lock()

    def _reader() -> None:
        assert proc.stdout is not None
        for raw_line in proc.stdout:
            m = URL_RE.search(raw_line)
            if m:
                found = m.group(0).rstrip("/")
                with lock:
                    changed = found != state["url"]
                    if changed:
                        state["url"] = found
                        state["synced"] = False
                if changed:
                    log(f"Assigned tunnel URL: {found}")
                    write_tunnel_file(found)
                    time.sleep(2.5)
                    ok = update_gist(found)
                    with lock:
                        state["synced"] = ok
                    notify_telegram(found)

    reader = threading.Thread(target=_reader, daemon=True)
    reader.start()

    start_ts = time.time()
    last_check = 0.0
    failed_checks = 0

    try:
        while proc.poll() is None and not _stop_event.is_set() and not _rotate_event.is_set():
            time.sleep(1.0)
            now = time.time()
            with lock:
                cur_url = state["url"]
                synced = state["synced"]

            if not cur_url and now - start_ts > 75:
                log("Timed out waiting for trycloudflare URL (75s), restarting...")
                break

            if cur_url and not synced and now - last_check >= 20:
                last_check = now
                if update_gist(cur_url):
                    with lock:
                        state["synced"] = True
                continue

            if cur_url and now - last_check >= HEALTH_INTERVAL:
                last_check = now
                if http_health(cur_url, timeout=12.0):
                    if failed_checks > 0:
                        log("Public tunnel health recovered.")
                    failed_checks = 0
                else:
                    if http_health(TARGET_URL, timeout=4.0):
                        failed_checks += 1
                        log(f"Public tunnel health check failed ({failed_checks}/{MAX_FAILED_CHECKS}).")
                        if failed_checks >= MAX_FAILED_CHECKS:
                            log("Tunnel appears dead; forcing cloudflared restart...")
                            break
    finally:
        if _rotate_event.is_set():
            log("Manual tunnel rotation requested.")
            _rotate_event.clear()
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=6)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        reader.join(timeout=3)


def _start_rescue_thread() -> threading.Thread | None:
    try:
        from app.rescue import RescuePoller
    except Exception as exc:
        log(f"Rescue module unavailable: {exc}")
        return None

    poller = RescuePoller(log)

    def _loop() -> None:
        # Let tunnel initialize first before first rescue poll
        if _stop_event.wait(12.0):
            return
        log("Slow-Gist rescue poller started (normal=300s, offline=25s).")
        while not _stop_event.is_set():
            try:
                ready = cf_ready("127.0.0.1:20249")
                poller.tick(ready)
            except Exception as exc:
                log(f"[rescue] loop error: {exc}")
            _stop_event.wait(10.0)

    t = threading.Thread(target=_loop, name="gvsrv-rescue", daemon=True)
    t.start()
    return t


def main() -> None:
    def _on_term(signum, _frame):
        log(f"Received signal {signum}, shutting down.")
        _stop_event.set()

    def _on_usr1(_signum, _frame):
        _rotate_event.set()

    signal.signal(signal.SIGTERM, _on_term)
    signal.signal(signal.SIGINT, _on_term)
    if hasattr(signal, "SIGUSR1"):
        signal.signal(signal.SIGUSR1, _on_usr1)

    cf_bin = find_cloudflared()
    has_token = TUNNEL_TOKEN_FILE.is_file() and TUNNEL_TOKEN_FILE.stat().st_size >= 60
    log(
        f"Watchdog initialized (binary={cf_bin}, mode={'named' if has_token else 'quick'}, "
        f"protocol={CF_PROTOCOL})"
    )
    _start_rescue_thread()

    while not _stop_event.is_set():
        try:
            if TUNNEL_TOKEN_FILE.is_file() and TUNNEL_TOKEN_FILE.stat().st_size >= 60:
                run_named_once(cf_bin)
            else:
                run_quick_once(cf_bin)
        except Exception as exc:
            log(f"Watchdog loop error: {exc}")
        if not _stop_event.is_set():
            _stop_event.wait(4.0)


if __name__ == "__main__":
    main()
