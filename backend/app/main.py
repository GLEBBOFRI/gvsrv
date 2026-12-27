from __future__ import annotations

import asyncio
import os
import re
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, File, Form, HTTPException, Query, Request, UploadFile, WebSocket, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, Response
from pydantic import BaseModel, Field

from . import logs as logs_mod
from . import rescue as rescue_mod
from . import services as services_mod
from . import terminal as terminal_mod
from . import vpn as vpn_mod
from .auth import AuthDep, auth_manager, clear_sso_cookie, set_sso_cookie
from .config import hash_password, settings, verify_password
from .telemetry import get_lan_clients, get_top_processes, telemetry


@asynccontextmanager
async def lifespan(_: FastAPI):
    telemetry.start()
    try:
        yield
    finally:
        await telemetry.stop()


app = FastAPI(
    title="GV.srv API",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "Accept", "X-GV-Auth"],
    max_age=86400,
)


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    response: Response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("X-Frame-Options", "DENY")
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    return response


# ---------- Schemas ----------

class LoginBody(BaseModel):
    username: str = Field(..., min_length=1, max_length=64)
    password: str = Field(..., min_length=1, max_length=256)
    remember: bool = True


class SsoVerifyBody(BaseModel):
    token: str = Field(..., min_length=1, max_length=2048)


class SsoLoginBody(BaseModel):
    username: str = Field(..., min_length=1, max_length=64)
    password: str = Field(..., min_length=1, max_length=256)
    remember: bool = True
    client_ip: str = "127.0.0.1"


class PasswordChangeBody(BaseModel):
    current_password: str = Field(..., min_length=1, max_length=256)
    new_password: str = Field(..., min_length=8, max_length=256)


class ExecBody(BaseModel):
    command: str = Field(..., min_length=1, max_length=2000)


class PingHostBody(BaseModel):
    host: str = Field(..., min_length=1, max_length=128)


class VpnSelectBody(BaseModel):
    proxy: str = Field(..., min_length=1, max_length=256)


class VpnModeBody(BaseModel):
    mode: str = Field(..., min_length=1, max_length=16)


class VpnDelayBody(BaseModel):
    names: list[str] = Field(..., min_length=1, max_length=80)
    url: str = "http://www.gstatic.com/generate_204"
    timeout_ms: int = Field(default=4500, ge=500, le=15000)


class VpnPreviewBody(BaseModel):
    content: str = ""
    url: str = ""
    mode: str = "smart_merge"
    preserve_router_blocks: bool = True


class VpnApplyBody(BaseModel):
    yaml: str = Field(..., min_length=10)
    force_restart: bool = False
    subscription_id: str | None = None


class SubscriptionCreateBody(BaseModel):
    name: str = Field(..., min_length=1, max_length=80)
    url: str = Field(..., min_length=8, max_length=1024)
    mode: str = "smart_merge"


class ConfirmBody(BaseModel):
    confirm: bool = False


class VpnOverlayUpdateBody(BaseModel):
    pinned_rules: list[str] | None = None
    external_controller: str | None = None
    apply_now: bool = False


class RescueSecretBody(BaseModel):
    rescue_secret: str = Field(..., min_length=8, max_length=256)


def _require_loopback(request: Request) -> None:
    host = request.client.host if request.client else ""
    if host not in ("127.0.0.1", "::1"):
        raise HTTPException(status_code=403, detail="Loopback only.")
    # Reject requests forwarded from Cloudflare/external proxy even over localhost
    if request.headers.get("cf-ray") or request.headers.get("cf-connecting-ip"):
        raise HTTPException(status_code=403, detail="Direct loopback only.")


# ---------- Public Health & Auth ----------

@app.get("/api/health")
async def api_health():
    return {"ok": True, "service": "gvsrv"}


@app.post("/api/auth/login")
async def api_login(body: LoginBody, request: Request, response: Response):
    res = await auth_manager.authenticate(
        request, body.username, body.password, body.remember
    )
    set_sso_cookie(response, request, res["token"], remember=body.remember)
    return res


@app.get("/api/auth/me")
async def api_me(session: dict[str, Any] = AuthDep):
    rescue_info = rescue_mod.get_rescue_info()
    return {
        "username": session.get("sub"),
        "expires_at": session.get("exp"),
        "tunnel_url": settings.get_tunnel_url(),
        "gist_id": settings.GIST_ID,
        "rescue_gist_id": rescue_info["gist_id"],
        "rescue_enabled": rescue_info["enabled"],
    }


@app.post("/api/auth/logout")
async def api_logout(
    request: Request, response: Response, session: dict[str, Any] = AuthDep
):
    auth_manager.revoke_token(session)
    clear_sso_cookie(response, request)
    return {"ok": True}


@app.post("/api/auth/logout-all")
async def api_logout_all(
    request: Request, response: Response, _: dict[str, Any] = AuthDep
):
    auth_manager.bump_epoch()
    clear_sso_cookie(response, request)
    return {"ok": True}


@app.post("/api/auth/password")
async def api_change_password(
    body: PasswordChangeBody,
    request: Request,
    response: Response,
    _: dict[str, Any] = AuthDep,
):
    if not verify_password(body.current_password, settings.AUTH_PASSWORD_HASH):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Текущий пароль указан неверно.",
        )
    new_hash = hash_password(body.new_password)
    settings.update_env_var("AUTH_PASSWORD_HASH", new_hash)
    auth_manager.bump_epoch()
    token, exp = auth_manager.issue_token(settings.AUTH_USER, remember=True)
    set_sso_cookie(response, request, token, remember=True)
    return {
        "ok": True,
        "token": token,
        "expires_at": exp,
        "message": "Пароль обновлён, все старые сессии завершены.",
    }


# ---------- Loopback-Only SSO Endpoints for Sibling Apps (GV.study) ----------

@app.post("/api/sso/verify")
async def api_sso_verify(body: SsoVerifyBody, request: Request):
    _require_loopback(request)
    payload = auth_manager.verify_token(body.token)
    if not payload:
        raise HTTPException(status_code=401, detail="Invalid or expired SSO token.")
    return {
        "ok": True,
        "username": payload.get("sub"),
        "expires_at": payload.get("exp"),
    }


@app.post("/api/sso/login")
async def api_sso_login(body: SsoLoginBody, request: Request):
    _require_loopback(request)
    return await auth_manager.authenticate_ip(
        body.client_ip or "127.0.0.1",
        body.username,
        body.password,
        body.remember,
    )


@app.post("/api/sso/logout")
async def api_sso_logout(body: SsoVerifyBody, request: Request):
    _require_loopback(request)
    payload = auth_manager.verify_token(body.token)
    if payload:
        auth_manager.revoke_token(payload)
    return {"ok": True}


@app.post("/api/terminal/ticket")
async def api_terminal_ticket(session: dict[str, Any] = AuthDep):
    ticket = auth_manager.issue_ws_ticket(str(session.get("sub", settings.AUTH_USER)))
    return {"ticket": ticket}


# ---------- System Telemetry & Power ----------

@app.get("/api/system/overview")
async def api_system_overview(_: dict[str, Any] = AuthDep):
    data = telemetry.get_overview()
    data["tunnels"] = services_mod.get_active_tunnels()
    return data


@app.get("/api/system/processes")
async def api_system_processes(
    limit: int = Query(default=25, ge=5, le=100),
    _: dict[str, Any] = AuthDep,
):
    return {"processes": get_top_processes(limit=limit)}


@app.get("/api/system/clients")
async def api_system_clients(_: dict[str, Any] = AuthDep):
    return {"clients": get_lan_clients()}


@app.post("/api/system/ping")
async def api_system_ping(body: PingHostBody, _: dict[str, Any] = AuthDep):
    host = body.host.strip()
    if not re.match(r"^[a-zA-Z0-9._:-]{1,128}$", host):
        raise HTTPException(status_code=400, detail="Недопустимый адрес для ping.")
    proc = await asyncio.create_subprocess_exec(
        "ping",
        "-c",
        "4",
        "-W",
        "2",
        host,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT,
    )
    out, _ = await asyncio.wait_for(proc.communicate(), timeout=15)
    return {
        "ok": proc.returncode == 0,
        "host": host,
        "output": out.decode("utf-8", errors="replace"),
    }


@app.post("/api/system/reboot")
async def api_system_reboot(body: ConfirmBody, _: dict[str, Any] = AuthDep):
    if not body.confirm:
        raise HTTPException(status_code=400, detail="Требуется подтверждение перезагрузки.")

    async def _do_reboot():
        await asyncio.sleep(1.0)
        proc = await asyncio.create_subprocess_exec("reboot")
        await proc.wait()

    asyncio.create_task(_do_reboot())
    return {
        "ok": True,
        "message": "Сервер перезагружается. Через 40–60 секунд туннель переподключится автоматически.",
    }


@app.post("/api/tunnel/rotate")
async def api_tunnel_rotate(_: dict[str, Any] = AuthDep):
    return await services_mod.run_service_action("gvsrv-tunnel", "restart")


# ---------- Services ----------

@app.get("/api/services")
async def api_services_list(
    all_services: bool = Query(default=False, alias="all"),
    _: dict[str, Any] = AuthDep,
):
    return {
        "services": services_mod.list_services(include_all=all_services),
        "tunnels": services_mod.get_active_tunnels(),
    }


@app.post("/api/services/{name}/{action}")
async def api_service_action(name: str, action: str, _: dict[str, Any] = AuthDep):
    try:
        return await services_mod.run_service_action(name, action)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


# ---------- VPN / Mihomo ----------

@app.get("/api/vpn/status")
async def api_vpn_status(_: dict[str, Any] = AuthDep):
    return await vpn_mod.get_vpn_status()


@app.put("/api/vpn/group/{group}")
async def api_vpn_select(group: str, body: VpnSelectBody, _: dict[str, Any] = AuthDep):
    try:
        return await vpn_mod.select_proxy(group, body.proxy)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.put("/api/vpn/mode")
async def api_vpn_mode(body: VpnModeBody, _: dict[str, Any] = AuthDep):
    try:
        return await vpn_mod.set_mode(body.mode)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/vpn/delay")
async def api_vpn_delay(body: VpnDelayBody, _: dict[str, Any] = AuthDep):
    delays = await vpn_mod.test_proxy_delays(
        body.names, url=body.url, timeout_ms=body.timeout_ms
    )
    return {"delays": delays}


@app.get("/api/vpn/config")
async def api_vpn_config_raw(_: dict[str, Any] = AuthDep):
    if not settings.MIHOMO_CONFIG.is_file():
        raise HTTPException(status_code=404, detail="config.yaml не найден.")
    raw = settings.MIHOMO_CONFIG.read_text(encoding="utf-8", errors="replace")
    return {"path": str(settings.MIHOMO_CONFIG), "yaml": raw}


@app.post("/api/vpn/config/preview")
async def api_vpn_config_preview(body: VpnPreviewBody, _: dict[str, Any] = AuthDep):
    try:
        return await vpn_mod.preview_config_update(
            content=body.content,
            url=body.url,
            mode=body.mode,
            preserve_router_blocks=body.preserve_router_blocks,
        )
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/vpn/config/upload-preview")
async def api_vpn_upload_preview(
    file: UploadFile = File(...),
    mode: str = Form("smart_merge"),
    preserve_router_blocks: bool = Form(True),
    _: dict[str, Any] = AuthDep,
):
    raw_bytes = await file.read()
    if len(raw_bytes) > 6 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="Файл слишком большой (макс. 6 МБ).")
    try:
        text = raw_bytes.decode("utf-8", errors="replace")
        return await vpn_mod.preview_config_update(
            content=text,
            mode=mode,
            preserve_router_blocks=preserve_router_blocks,
        )
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/vpn/config/apply")
async def api_vpn_config_apply(body: VpnApplyBody, _: dict[str, Any] = AuthDep):
    try:
        res = await vpn_mod.apply_validated_yaml(
            body.yaml, force_restart=body.force_restart
        )
        if body.subscription_id:
            try:
                import yaml

                parsed = yaml.safe_load(body.yaml) or {}
                cnt = len(parsed.get("proxies") or [])
                vpn_mod.touch_subscription(body.subscription_id, cnt)
            except Exception:
                pass
        return res
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.get("/api/vpn/backups")
async def api_vpn_backups(_: dict[str, Any] = AuthDep):
    return {"backups": vpn_mod.list_backups()}


@app.post("/api/vpn/backups/{name}/restore")
async def api_vpn_backup_restore(name: str, _: dict[str, Any] = AuthDep):
    try:
        return await vpn_mod.restore_backup(name)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.get("/api/vpn/backups/{name}/download")
async def api_vpn_backup_download(name: str, _: dict[str, Any] = AuthDep):
    if not vpn_mod.BACKUP_NAME_RE.match(name):
        raise HTTPException(status_code=400, detail="Недопустимое имя бэкапа.")
    target = settings.MIHOMO_DIR / "backups" / name
    if not target.is_file():
        raise HTTPException(status_code=404, detail="Бэкап не найден.")
    return PlainTextResponse(
        target.read_text(encoding="utf-8", errors="replace"),
        media_type="text/yaml; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{name}"'},
    )


@app.get("/api/vpn/subscriptions")
async def api_vpn_subs_list(_: dict[str, Any] = AuthDep):
    return {"subscriptions": vpn_mod.list_subscriptions()}


@app.post("/api/vpn/subscriptions")
async def api_vpn_subs_add(body: SubscriptionCreateBody, _: dict[str, Any] = AuthDep):
    try:
        return vpn_mod.add_subscription(body.name, body.url, body.mode)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.delete("/api/vpn/subscriptions/{sub_id}")
async def api_vpn_subs_delete(sub_id: str, _: dict[str, Any] = AuthDep):
    if not vpn_mod.delete_subscription(sub_id):
        raise HTTPException(status_code=404, detail="Подписка не найдена.")
    return {"ok": True}


@app.get("/api/vpn/overlay")
async def api_vpn_overlay_get(_: dict[str, Any] = AuthDep):
    return vpn_mod.get_overlay_info()


@app.put("/api/vpn/overlay")
async def api_vpn_overlay_put(body: VpnOverlayUpdateBody, _: dict[str, Any] = AuthDep):
    try:
        overlay = vpn_mod.update_overlay(
            pinned_rules=body.pinned_rules,
            external_controller=body.external_controller,
        )
        res: dict[str, Any] = {"ok": True, "overlay": overlay}
        if body.apply_now:
            res["apply"] = await vpn_mod.apply_overlay_to_current()
        return res
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.get("/api/rescue/info")
async def api_rescue_info(_: dict[str, Any] = AuthDep):
    return rescue_mod.get_rescue_info()


@app.post("/api/rescue/secret")
async def api_rescue_secret(body: RescueSecretBody, _: dict[str, Any] = AuthDep):
    secret_val = body.rescue_secret.strip()
    if len(secret_val) < 8:
        raise HTTPException(status_code=400, detail="Rescue-пароль должен быть не короче 8 символов.")
    settings.update_env_var("RESCUE_SECRET", secret_val)
    await asyncio.to_thread(rescue_mod.publish_ready_status)
    return {
        "ok": True,
        "message": "Rescue-пароль сохранён на роутере (действует сразу без перезапуска).",
    }


# ---------- Logs ----------

@app.get("/api/logs")
async def api_logs(
    source: str = Query(default="system"),
    limit: int = Query(default=200, ge=20, le=1500),
    q: str = Query(default=""),
    _: dict[str, Any] = AuthDep,
):
    return await logs_mod.read_logs(source=source, limit=limit, query=q)


# ---------- Terminal ----------

@app.post("/api/terminal/exec")
async def api_terminal_exec(body: ExecBody, _: dict[str, Any] = AuthDep):
    return await terminal_mod.exec_oneshot(body.command)


@app.websocket("/api/ws/terminal")
async def ws_terminal(websocket: WebSocket):
    ticket = websocket.query_params.get("ticket", "")
    user = auth_manager.consume_ws_ticket(ticket)
    if not user:
        await websocket.close(code=4401)
        return
    await terminal_mod.run_pty_session(websocket)


# ---------- Optional LAN Static Frontend Fallback ----------

def _safe_frontend_file(rel: str) -> Path | None:
    base = settings.FRONTEND_DIR.resolve()
    if not base.is_dir():
        return None
    target = (base / rel.lstrip("/")).resolve()
    try:
        target.relative_to(base)
    except ValueError:
        return None
    return target if target.is_file() else None


@app.get("/")
async def serve_index():
    idx = _safe_frontend_file("index.html")
    if idx:
        return FileResponse(idx)
    return JSONResponse({"ok": True, "service": "gvsrv", "ui": "https://gvsrv.detron.ru"})


@app.get("/{path:path}")
async def serve_static(path: str):
    if path.startswith("api/"):
        raise HTTPException(status_code=404, detail="Not found")
    target = _safe_frontend_file(path)
    if target:
        return FileResponse(target)
    raise HTTPException(status_code=404, detail="Not found")
