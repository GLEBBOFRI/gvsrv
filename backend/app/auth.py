from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import secrets
import time
from collections import defaultdict, deque
from typing import Any

from fastapi import Depends, HTTPException, Request, Response, status

from .config import settings, verify_password

MAX_FAILED_ATTEMPTS = 5
FAIL_WINDOW_SECONDS = 600
LOCKOUT_SECONDS = 900
DEFAULT_TTL_SECONDS = 24 * 3600
REMEMBER_TTL_SECONDS = 7 * 24 * 3600
WS_TICKET_TTL_SECONDS = 30
MUTATING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


def _b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64u_decode(data: str) -> bytes:
    pad = "=" * ((4 - len(data) % 4) % 4)
    return base64.urlsafe_b64decode(data + pad)


class AuthManager:
    def __init__(self) -> None:
        self._failures: dict[str, deque[float]] = defaultdict(deque)
        self._locked_until: dict[str, float] = {}
        self._revoked_jti: dict[str, float] = {}
        self._ws_tickets: dict[str, tuple[str, float]] = {}
        self._epoch_file = settings.DATA_DIR / ".token_epoch"
        self._token_epoch = self._load_epoch()

    def _load_epoch(self) -> int:
        try:
            if self._epoch_file.is_file():
                return int(self._epoch_file.read_text(encoding="utf-8").strip())
        except (OSError, ValueError):
            pass
        return 1

    def bump_epoch(self) -> None:
        """Invalidate all previously issued tokens across gvsrv & study."""
        self._token_epoch += 1
        try:
            self._epoch_file.write_text(str(self._token_epoch), encoding="utf-8")
        except OSError:
            pass

    @staticmethod
    def client_ip(request: Request) -> str:
        cf_ip = request.headers.get("cf-connecting-ip", "").strip()
        if cf_ip:
            return cf_ip
        xff = request.headers.get("x-forwarded-for", "").strip()
        if xff:
            return xff.split(",")[0].strip()
        return request.client.host if request.client else "unknown"

    def check_lockout(self, ip: str) -> int:
        now = time.time()
        until = self._locked_until.get(ip, 0.0)
        if until > now:
            return int(until - now) + 1
        if ip in self._locked_until:
            del self._locked_until[ip]
        return 0

    def record_failure(self, ip: str) -> int:
        now = time.time()
        bucket = self._failures[ip]
        while bucket and now - bucket[0] > FAIL_WINDOW_SECONDS:
            bucket.popleft()
        bucket.append(now)
        if len(bucket) >= MAX_FAILED_ATTEMPTS:
            self._locked_until[ip] = now + LOCKOUT_SECONDS
            bucket.clear()
            return LOCKOUT_SECONDS
        return 0

    def clear_failures(self, ip: str) -> None:
        self._failures.pop(ip, None)
        self._locked_until.pop(ip, None)

    def _sign(self, payload_b64: str) -> str:
        sig = hmac.new(
            settings.SESSION_SECRET.encode("utf-8"),
            payload_b64.encode("ascii"),
            hashlib.sha256,
        ).digest()
        return _b64u_encode(sig)

    def issue_token(self, username: str, remember: bool = True) -> tuple[str, int]:
        now = int(time.time())
        ttl = REMEMBER_TTL_SECONDS if remember else DEFAULT_TTL_SECONDS
        payload = {
            "sub": username,
            "iat": now,
            "exp": now + ttl,
            "ep": self._token_epoch,
            "jti": secrets.token_hex(12),
        }
        payload_b64 = _b64u_encode(
            json.dumps(payload, separators=(",", ":")).encode("utf-8")
        )
        sig = self._sign(payload_b64)
        return f"gv1.{payload_b64}.{sig}", payload["exp"]

    def verify_token(self, token: str) -> dict[str, Any] | None:
        if not token or not token.startswith("gv1."):
            return None
        parts = token.split(".")
        if len(parts) != 3:
            return None
        _, payload_b64, sig = parts
        expected = self._sign(payload_b64)
        if not hmac.compare_digest(sig, expected):
            return None
        try:
            payload = json.loads(_b64u_decode(payload_b64).decode("utf-8"))
        except Exception:
            return None
        now = time.time()
        if payload.get("exp", 0) < now:
            return None
        if payload.get("ep") != self._token_epoch:
            return None
        jti = payload.get("jti", "")
        if jti in self._revoked_jti:
            return None
        return payload

    def revoke_token(self, payload: dict[str, Any]) -> None:
        jti = payload.get("jti")
        exp = float(payload.get("exp", time.time() + 3600))
        if jti:
            self._revoked_jti[jti] = exp
        now = time.time()
        for k in [k for k, v in self._revoked_jti.items() if v < now]:
            del self._revoked_jti[k]

    def issue_ws_ticket(self, username: str) -> str:
        now = time.time()
        for k in [k for k, (_, exp) in self._ws_tickets.items() if exp < now]:
            del self._ws_tickets[k]
        ticket = secrets.token_urlsafe(32)
        self._ws_tickets[ticket] = (username, now + WS_TICKET_TTL_SECONDS)
        return ticket

    def consume_ws_ticket(self, ticket: str) -> str | None:
        if not ticket:
            return None
        entry = self._ws_tickets.pop(ticket, None)
        if not entry:
            return None
        username, exp = entry
        if exp < time.time():
            return None
        return username

    async def authenticate_ip(
        self, ip: str, username: str, password: str, remember: bool
    ) -> dict[str, Any]:
        locked = self.check_lockout(ip)
        if locked > 0:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=f"Слишком много неудачных попыток. Повторите через {locked} сек.",
                headers={"Retry-After": str(locked)},
            )

        if not settings.AUTH_PASSWORD_HASH:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Пароль сервера не настроен в .env (AUTH_PASSWORD_HASH).",
            )

        user_ok = hmac.compare_digest(
            username.strip().lower(), settings.AUTH_USER.lower()
        )
        pass_ok = verify_password(password, settings.AUTH_PASSWORD_HASH)

        if not (user_ok and pass_ok):
            await asyncio.sleep(0.32)
            lock = self.record_failure(ip)
            if lock > 0:
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail=f"Вход временно заблокирован на {lock // 60} мин.",
                    headers={"Retry-After": str(lock)},
                )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Неверный логин или пароль.",
            )

        self.clear_failures(ip)
        token, exp = self.issue_token(settings.AUTH_USER, remember=remember)
        return {
            "token": token,
            "username": settings.AUTH_USER,
            "expires_at": exp,
            "remember": remember,
        }

    async def authenticate(
        self, request: Request, username: str, password: str, remember: bool
    ) -> dict[str, Any]:
        return await self.authenticate_ip(
            self.client_ip(request), username, password, remember
        )


auth_manager = AuthManager()


def _cookie_scope(request: Request) -> tuple[str | None, bool]:
    """Return (domain, secure) for the shared SSO cookie based on request host/scheme."""
    host = (request.headers.get("host") or "").split(":", 1)[0].lower()
    proto = (request.headers.get("x-forwarded-proto") or request.url.scheme or "").lower()
    is_https = proto == "https" or host.endswith(".detron.ru") or host.endswith(".trycloudflare.com")
    dom = settings.SSO_COOKIE_DOMAIN.lstrip(".")
    if dom and (host == dom or host.endswith("." + dom)):
        return f".{dom}", True
    return None, is_https


def set_sso_cookie(
    response: Response, request: Request, token: str, remember: bool = True
) -> None:
    domain, secure = _cookie_scope(request)
    kwargs: dict[str, Any] = {
        "key": settings.SSO_COOKIE_NAME,
        "value": token,
        "path": "/",
        "httponly": True,
        "secure": secure,
        "samesite": "lax",
    }
    if domain:
        kwargs["domain"] = domain
    if remember:
        kwargs["max_age"] = REMEMBER_TTL_SECONDS
    response.set_cookie(**kwargs)


def clear_sso_cookie(response: Response, request: Request) -> None:
    domain, secure = _cookie_scope(request)
    kwargs: dict[str, Any] = {
        "key": settings.SSO_COOKIE_NAME,
        "path": "/",
        "httponly": True,
        "secure": secure,
        "samesite": "lax",
    }
    if domain:
        kwargs["domain"] = domain
    response.delete_cookie(**kwargs)


def extract_bearer(request: Request) -> str:
    header = request.headers.get("authorization", "")
    if header.lower().startswith("bearer "):
        return header[7:].strip()
    return ""


async def require_auth(request: Request) -> dict[str, Any]:
    bearer = extract_bearer(request)
    if bearer:
        payload = auth_manager.verify_token(bearer)
        if payload:
            return payload

    cookie_tok = request.cookies.get(settings.SSO_COOKIE_NAME, "").strip()
    if cookie_tok:
        payload = auth_manager.verify_token(cookie_tok)
        if payload:
            # Defense-in-depth CSRF check for cookie-authenticated state-changing calls
            if request.method.upper() in MUTATING_METHODS:
                origin = (request.headers.get("origin") or "").rstrip("/")
                has_hdr = request.headers.get("x-gv-auth") == "1"
                if origin and origin not in settings.ALLOWED_ORIGINS:
                    raise HTTPException(
                        status_code=status.HTTP_403_FORBIDDEN,
                        detail="Недопустимый Origin.",
                    )
                if not origin and not has_hdr:
                    raise HTTPException(
                        status_code=status.HTTP_403_FORBIDDEN,
                        detail="Отсутствует заголовок авторизации.",
                    )
            return payload

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Требуется авторизация.",
    )


AuthDep = Depends(require_auth)
