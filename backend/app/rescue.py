"""Encrypted Slow-Gist Out-of-Band Rescue channel for GV.srv (zero extra processes)."""

from __future__ import annotations

import asyncio
import base64
import datetime as dt
import hashlib
import hmac
import json
import os
import secrets
import socket
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable

from .config import ENV_FILE, settings

RESCUE_CMD_FILE = "rescue_command.json"
RESCUE_STATUS_FILE = "rescue_status.json"
DEFAULT_ITERATIONS = 150_000
MAX_CMD_AGE_SEC = 86_400
NORMAL_POLL_SEC = 300
DOWN_GRACE_SEC = 40
RESCUE_POLL_SEC = 25


def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"))


def _derive_keys(passphrase: str, salt: bytes, iterations: int) -> tuple[bytes, bytes]:
    master = hashlib.pbkdf2_hmac(
        "sha256",
        passphrase.encode("utf-8"),
        salt,
        iterations,
        dklen=64,
    )
    return master[:32], master[32:]


def _xor_keystream(enc_key: bytes, nonce: bytes, data: bytes) -> bytes:
    out = bytearray(len(data))
    offset = 0
    counter = 0
    total = len(data)
    while offset < total:
        block = hmac.digest(
            enc_key,
            nonce + counter.to_bytes(4, "big"),
            "sha256",
        )
        take = min(32, total - offset)
        for i in range(take):
            out[offset + i] = data[offset + i] ^ block[i]
        offset += take
        counter += 1
    return bytes(out)


def encrypt_envelope(
    payload: dict[str, Any],
    passphrase: str,
    *,
    iterations: int = DEFAULT_ITERATIONS,
) -> dict[str, Any]:
    """Encrypt JSON payload using PBKDF2-HMAC-SHA256 + HMAC-SHA256 CTR + Encrypt-then-MAC."""
    if not passphrase:
        raise ValueError("Rescue-пароль не задан.")
    req_id = str(payload.get("request_id") or secrets.token_hex(12))
    payload = dict(payload)
    payload["request_id"] = req_id
    payload.setdefault("ts", int(time.time()))

    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(16)
    enc_key, mac_key = _derive_keys(passphrase, salt, iterations)
    plaintext = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ct = _xor_keystream(enc_key, nonce, plaintext)
    tag = hmac.digest(mac_key, b"gv-rescue-v1|" + salt + nonce + ct, "sha256")
    return {
        "v": 1,
        "alg": "gv-etm-sha256-v1",
        "request_id": req_id,
        "iterations": iterations,
        "salt": _b64e(salt),
        "nonce": _b64e(nonce),
        "ct": _b64e(ct),
        "tag": _b64e(tag),
    }


def decrypt_envelope(envelope: dict[str, Any], passphrase: str) -> dict[str, Any]:
    """Authenticate and decrypt a rescue command envelope in constant time."""
    if not isinstance(envelope, dict) or envelope.get("v") != 1 or envelope.get("alg") != "gv-etm-sha256-v1":
        raise ValueError("Неподдерживаемый формат аварийного пакета.")
    if not passphrase:
        raise ValueError("На роутере не настроен RESCUE_SECRET.")

    iterations = int(envelope.get("iterations") or 0)
    if iterations < 50_000 or iterations > 1_000_000:
        raise ValueError("Недопустимые параметры KDF.")

    try:
        salt = _b64d(str(envelope["salt"]))
        nonce = _b64d(str(envelope["nonce"]))
        ct = _b64d(str(envelope["ct"]))
        tag = _b64d(str(envelope["tag"]))
    except Exception as exc:
        raise ValueError("Повреждённая кодировка аварийного пакета.") from exc

    if len(salt) != 16 or len(nonce) != 16 or len(tag) != 32 or not ct:
        raise ValueError("Некорректные размеры полей пакета.")
    if len(ct) > 2 * 1024 * 1024:
        raise ValueError("Пакет превышает лимит 2 МБ.")

    enc_key, mac_key = _derive_keys(passphrase, salt, iterations)
    expected_tag = hmac.digest(mac_key, b"gv-rescue-v1|" + salt + nonce + ct, "sha256")
    if not hmac.compare_digest(expected_tag, tag):
        raise ValueError("Неверный Rescue-пароль или подпись пакета не совпала.")

    plaintext = _xor_keystream(enc_key, nonce, ct)
    try:
        payload = json.loads(plaintext.decode("utf-8"))
    except Exception as exc:
        raise ValueError("Не удалось разобрать JSON внутри пакета.") from exc

    if not isinstance(payload, dict):
        raise ValueError("Некорректная структура команды.")
    if str(payload.get("request_id") or "") != str(envelope.get("request_id") or ""):
        raise ValueError("Несовпадение request_id в пакете.")

    ts = int(payload.get("ts") or 0)
    now = int(time.time())
    if abs(now - ts) > MAX_CMD_AGE_SEC:
        raise ValueError("Команда просрочена (старше 24 часов) — отправьте заново.")

    return payload


def _read_env_value(key: str, default: str = "") -> str:
    """Read fresh value from backend/.env so password rotations apply without restarting watchdog."""
    if ENV_FILE.is_file():
        try:
            for line in ENV_FILE.read_text(encoding="utf-8", errors="replace").splitlines():
                if line.startswith(f"{key}="):
                    return line.split("=", 1)[1].strip()
        except OSError:
            pass
    return os.getenv(key, default).strip()


def _state_path() -> Path:
    return settings.DATA_DIR / "rescue_state.json"


def load_rescue_state() -> dict[str, Any]:
    p = _state_path()
    if p.is_file():
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
        except Exception:
            pass
    return {"processed_ids": [], "last_status": None}


def save_rescue_state(state: dict[str, Any]) -> None:
    p = _state_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    # Trim processed IDs to last 50
    ids = list(state.get("processed_ids") or [])[-50:]
    state["processed_ids"] = ids
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, p)


def get_rescue_info() -> dict[str, Any]:
    gist_id = _read_env_value("RESCUE_GIST_ID", settings.RESCUE_GIST_ID)
    has_secret = bool(_read_env_value("RESCUE_SECRET", settings.RESCUE_SECRET))
    state = load_rescue_state()
    return {
        "enabled": bool(gist_id and has_secret and _read_env_value("GITHUB_TOKEN", settings.GITHUB_TOKEN)),
        "gist_id": gist_id,
        "has_secret": has_secret,
        "normal_poll_sec": NORMAL_POLL_SEC,
        "rescue_poll_sec": RESCUE_POLL_SEC,
        "last_status": state.get("last_status"),
    }


def _patch_rescue_gist(
    gist_id: str,
    token: str,
    files: dict[str, dict[str, str]],
) -> bool:
    body = json.dumps({"files": files}, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        f"https://api.github.com/gists/{gist_id}",
        data=body,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "Content-Type": "application/json",
            "User-Agent": "gvsrv-rescue/1.0",
            "X-GitHub-Api-Version": "2022-11-28",
        },
        method="PATCH",
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return 200 <= resp.status < 300
    except Exception:
        return False


def _now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def publish_ready_status(message: str = "Rescue-пароль задан — аварийный канал полностью готов к работе.") -> bool:
    gist_id = _read_env_value("RESCUE_GIST_ID", settings.RESCUE_GIST_ID)
    token = _read_env_value("GITHUB_TOKEN", settings.GITHUB_TOKEN)
    if not gist_id or not token:
        return False
    obj = {
        "state": "ready",
        "updated_at": _now_iso(),
        "host": socket.gethostname(),
        "message": message,
    }
    ok = _patch_rescue_gist(
        gist_id,
        token,
        {RESCUE_STATUS_FILE: {"content": json.dumps(obj, ensure_ascii=False, indent=2)}},
    )
    if ok:
        state = load_rescue_state()
        state["last_status"] = obj
        save_rescue_state(state)
    return ok


def _cf_ready_sync(metrics_addr: str = "127.0.0.1:20249") -> int:
    try:
        req = urllib.request.Request(f"http://{metrics_addr}/ready")
        with urllib.request.urlopen(req, timeout=3.0) as resp:
            if resp.status != 200:
                return 0
            data = json.loads(resp.read().decode("utf-8"))
            return int(data.get("readyConnections") or 0)
    except Exception:
        return 0


class RescuePoller:
    """Slow-Gist poller embedded inside tunnel_watchdog.py (zero extra processes/RAM)."""

    def __init__(self, logger: Callable[[str], None]) -> None:
        self.log = logger
        self._etag: str = ""
        self._last_poll: float = 0.0
        self._down_since: float | None = None
        self._busy: bool = False

    def tick(self, ready_connections: int) -> None:
        if self._busy:
            return
        now = time.time()
        if ready_connections >= 1:
            self._down_since = None
            interval = NORMAL_POLL_SEC
        else:
            if self._down_since is None:
                self._down_since = now
            down_for = now - self._down_since
            interval = RESCUE_POLL_SEC if down_for >= DOWN_GRACE_SEC else NORMAL_POLL_SEC

        if now - self._last_poll < interval:
            return
        self._last_poll = now

        gist_id = _read_env_value("RESCUE_GIST_ID")
        token = _read_env_value("GITHUB_TOKEN")
        secret = _read_env_value("RESCUE_SECRET")
        if not gist_id or not token or not secret:
            return

        self._poll_once(gist_id, token, secret, fast_mode=(interval == RESCUE_POLL_SEC))

    def _poll_once(self, gist_id: str, token: str, secret: str, *, fast_mode: bool) -> None:
        headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "User-Agent": "gvsrv-rescue/1.0",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if self._etag:
            headers["If-None-Match"] = self._etag

        req = urllib.request.Request(
            f"https://api.github.com/gists/{gist_id}",
            headers=headers,
            method="GET",
        )
        try:
            with urllib.request.urlopen(req, timeout=18) as resp:
                etag = resp.headers.get("ETag")
                if etag:
                    self._etag = etag
                data = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            if exc.code == 304:
                return
            self.log(f"[rescue] Gist poll HTTP {exc.code}")
            return
        except Exception as exc:
            if fast_mode:
                self.log(f"[rescue] Gist poll error: {exc}")
            return

        files = data.get("files") or {}
        cmd_file = files.get(RESCUE_CMD_FILE)
        if not isinstance(cmd_file, dict):
            return
        raw_content = (cmd_file.get("content") or "").strip()
        if not raw_content or raw_content == "{}":
            return

        try:
            envelope = json.loads(raw_content)
        except Exception:
            return
        if not isinstance(envelope, dict) or not envelope.get("request_id"):
            return

        req_id = str(envelope["request_id"])
        state = load_rescue_state()
        if req_id in (state.get("processed_ids") or []):
            return

        self._busy = True
        try:
            self._handle_command(gist_id, token, secret, req_id, envelope, state)
        finally:
            self._busy = False
            self._etag = ""

    def _publish_status(
        self,
        gist_id: str,
        token: str,
        status_obj: dict[str, Any],
        *,
        clear_command: bool = False,
        state: dict[str, Any] | None = None,
    ) -> None:
        status_obj = dict(status_obj)
        status_obj.setdefault("updated_at", _now_iso())
        status_obj.setdefault("host", socket.gethostname())
        files: dict[str, dict[str, str]] = {
            RESCUE_STATUS_FILE: {
                "content": json.dumps(status_obj, ensure_ascii=False, indent=2)
            }
        }
        if clear_command:
            files[RESCUE_CMD_FILE] = {"content": "{}"}
        _patch_rescue_gist(gist_id, token, files)
        if state is not None:
            state["last_status"] = status_obj
            save_rescue_state(state)

    def _handle_command(
        self,
        gist_id: str,
        token: str,
        secret: str,
        req_id: str,
        envelope: dict[str, Any],
        state: dict[str, Any],
    ) -> None:
        self.log(f"[rescue] Received rescue command request_id={req_id}")
        state.setdefault("processed_ids", []).append(req_id)
        save_rescue_state(state)

        try:
            payload = decrypt_envelope(envelope, secret)
        except ValueError as exc:
            self.log(f"[rescue] Command rejected ({req_id}): {exc}")
            self._publish_status(
                gist_id,
                token,
                {
                    "state": "error",
                    "request_id": req_id,
                    "message": str(exc),
                },
                clear_command=True,
                state=state,
            )
            return

        action = str(payload.get("action") or "apply_vpn").strip()
        self._publish_status(
            gist_id,
            token,
            {
                "state": "applying",
                "request_id": req_id,
                "action": action,
                "message": "Роутер получил команду, выполняю...",
            },
            clear_command=True,
            state=state,
        )

        try:
            if action == "restart_mihomo":
                subprocess.run(["/etc/init.d/mihomo", "restart"], timeout=25, check=False)
                ready = self._wait_tunnel(22)
                self._publish_status(
                    gist_id,
                    token,
                    {
                        "state": "ok",
                        "request_id": req_id,
                        "action": action,
                        "tunnel_ready": ready >= 1,
                        "ready_connections": ready,
                        "message": (
                            f"Mihomo перезапущен, туннель онлайн ({ready} соед.)."
                            if ready >= 1
                            else "Mihomo перезапущен, но туннель пока не поднялся — проверь VPN-узлы."
                        ),
                    },
                    state=state,
                )
                return

            if action == "apply_vpn":
                content = str(payload.get("content") or "")
                url = str(payload.get("url") or "").strip()
                mode = str(payload.get("mode") or "smart_merge").strip()
                if mode not in ("smart_merge", "proxies_only", "full_replace"):
                    mode = "smart_merge"
                result = asyncio.run(
                    self._apply_vpn_async(content=content, url=url, mode=mode)
                )
                ready = self._wait_tunnel(25)
                self.log(
                    f"[rescue] Applied VPN config ({result['proxy_count']} proxies, "
                    f"group={result['main_group']}, tunnel_ready={ready})"
                )
                self._publish_status(
                    gist_id,
                    token,
                    {
                        "state": "ok",
                        "request_id": req_id,
                        "action": action,
                        "proxy_count": result["proxy_count"],
                        "main_group": result["main_group"],
                        "backup": result["backup"],
                        "tunnel_ready": ready >= 1,
                        "ready_connections": ready,
                        "message": (
                            f"Конфиг применён ({result['proxy_count']} серверов, группа «{result['main_group']}»), "
                            f"туннель поднялся ({ready} соед.)!"
                            if ready >= 1
                            else (
                                f"Конфиг применён ({result['proxy_count']} серверов, бэкап {result['backup']}), "
                                f"но туннель пока не подключился — проверь рабочесть узлов."
                            )
                        ),
                    },
                    state=state,
                )
                return

            raise ValueError(f"Неизвестное действие: {action}")
        except Exception as exc:
            self.log(f"[rescue] Failed ({req_id}): {exc}")
            self._publish_status(
                gist_id,
                token,
                {
                    "state": "error",
                    "request_id": req_id,
                    "action": action,
                    "message": str(exc)[:600],
                },
                state=state,
            )

    async def _apply_vpn_async(
        self, *, content: str, url: str, mode: str
    ) -> dict[str, Any]:
        from . import vpn as vpn_mod

        preview = await vpn_mod.preview_config_update(
            content=content,
            url=url,
            mode=mode,
            preserve_router_blocks=True,
        )
        if not preview.get("valid"):
            raise ValueError(
                f"Ошибка валидации mihomo -t:\n{preview.get('check_output', 'unknown')}"
            )
        applied = await vpn_mod.apply_validated_yaml(
            preview["yaml"],
            force_restart=True,
            auto_rollback=False,
        )
        summary = preview.get("summary") or {}
        return {
            "proxy_count": int(summary.get("new_proxy_count") or 0),
            "main_group": str(summary.get("main_group") or "Прокси"),
            "backup": str(applied.get("backup") or ""),
            "message": str(applied.get("message") or ""),
        }

    def _wait_tunnel(self, max_seconds: int = 25) -> int:
        deadline = time.time() + max_seconds
        while time.time() < deadline:
            ready = _cf_ready_sync()
            if ready >= 1:
                return ready
            time.sleep(2.0)
        return _cf_ready_sync()
