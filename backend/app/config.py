from __future__ import annotations

import hashlib
import hmac
import os
import secrets
from pathlib import Path

from dotenv import load_dotenv

BACKEND_DIR = Path(__file__).resolve().parents[1]
ROOT_DIR = BACKEND_DIR.parent
ENV_FILE = BACKEND_DIR / ".env"

if ENV_FILE.is_file():
    load_dotenv(ENV_FILE, override=False)


def hash_password(password: str, salt: bytes | None = None) -> str:
    """Hash password with scrypt using OWASP-safe parameters."""
    if salt is None:
        salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=16384,
        r=8,
        p=1,
        dklen=32,
    )
    return f"scrypt$16384$8$1${salt.hex()}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify plaintext password against stored scrypt hash in constant time."""
    if not stored_hash or not password:
        return False
    try:
        parts = stored_hash.strip().split("$")
        if len(parts) != 6 or parts[0] != "scrypt":
            return False
        n, r, p = int(parts[1]), int(parts[2]), int(parts[3])
        salt = bytes.fromhex(parts[4])
        expected = bytes.fromhex(parts[5])
        dk = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=n,
            r=r,
            p=p,
            dklen=len(expected),
        )
        return hmac.compare_digest(dk, expected)
    except (ValueError, TypeError):
        return False


class Settings:
    def __init__(self) -> None:
        self.HOST: str = os.getenv("HOST", "0.0.0.0")
        self.PORT: int = int(os.getenv("PORT", "8095"))

        self.AUTH_USER: str = os.getenv("AUTH_USER", "gleb").strip() or "gleb"
        self.AUTH_PASSWORD_HASH: str = os.getenv("AUTH_PASSWORD_HASH", "").strip()
        self.SESSION_SECRET: str = os.getenv("SESSION_SECRET", "").strip()

        raw_origins = os.getenv(
            "ALLOWED_ORIGINS",
            "https://gvsrv.detron.ru,https://study.detron.ru,https://home.detron.ru,https://files.detron.ru,https://gvsrv-api.detron.ru,"
            "https://glebbofri.github.io,"
            "http://192.168.1.1:8095,http://127.0.0.1:8095,http://localhost:8095,"
            "http://127.0.0.1:8080,http://localhost:8080",
        )
        self.ALLOWED_ORIGINS: list[str] = [
            o.strip().rstrip("/") for o in raw_origins.split(",") if o.strip()
        ]
        self.SSO_COOKIE_NAME: str = os.getenv("SSO_COOKIE_NAME", "gv_sso").strip() or "gv_sso"
        self.SSO_COOKIE_DOMAIN: str = os.getenv("SSO_COOKIE_DOMAIN", ".detron.ru").strip()
        self.PUBLIC_API_URL: str = os.getenv("PUBLIC_API_URL", "").strip().rstrip("/")

        self.DATA_DIR: Path = Path(os.getenv("DATA_DIR", str(BACKEND_DIR / "data")))
        self.FRONTEND_DIR: Path = Path(
            os.getenv("FRONTEND_DIR", str(ROOT_DIR / "frontend"))
        )

        self.MIHOMO_CONFIG: Path = Path(
            os.getenv("MIHOMO_CONFIG", "/etc/mihomo/config.yaml")
        )
        self.MIHOMO_DIR: Path = Path(os.getenv("MIHOMO_DIR", "/etc/mihomo"))
        self.MIHOMO_BIN: str = os.getenv("MIHOMO_BIN", "/usr/bin/mihomo")
        self.MIHOMO_API: str = os.getenv("MIHOMO_API", "http://127.0.0.1:9090").rstrip(
            "/"
        )
        self.MIHOMO_SECRET: str = os.getenv("MIHOMO_SECRET", "").strip()

        self.TUNNEL_URL_FILE: Path = Path(
            os.getenv("TUNNEL_URL_FILE", str(self.DATA_DIR / "tunnel_url.txt"))
        )
        self.GIST_ID: str = os.getenv("GIST_ID", "").strip()
        self.GIST_FILENAME: str = (
            os.getenv("GIST_FILENAME", "gvsrv-endpoint.json").strip()
            or "gvsrv-endpoint.json"
        )
        self.GITHUB_TOKEN: str = os.getenv("GITHUB_TOKEN", "").strip()
        self.RESCUE_GIST_ID: str = os.getenv("RESCUE_GIST_ID", "").strip()
        self.RESCUE_SECRET: str = os.getenv("RESCUE_SECRET", "").strip()
        self.MIHOMO_OVERLAY: Path = Path(
            os.getenv("MIHOMO_OVERLAY", str(self.DATA_DIR / "mihomo_overlay.yaml"))
        )

        self.DATA_DIR.mkdir(parents=True, exist_ok=True)
        self._ensure_session_secret()

    def _ensure_session_secret(self) -> None:
        if self.SESSION_SECRET:
            return
        secret_path = self.DATA_DIR / ".session_secret"
        if secret_path.is_file():
            val = secret_path.read_text(encoding="utf-8").strip()
            if val:
                self.SESSION_SECRET = val
                return
        generated = secrets.token_hex(32)
        secret_path.write_text(generated, encoding="utf-8")
        try:
            os.chmod(secret_path, 0o600)
        except OSError:
            pass
        self.SESSION_SECRET = generated

    def get_tunnel_url(self) -> str:
        if self.PUBLIC_API_URL:
            return self.PUBLIC_API_URL
        try:
            if self.TUNNEL_URL_FILE.is_file():
                url = self.TUNNEL_URL_FILE.read_text(encoding="utf-8").strip()
                if url.startswith("https://"):
                    return url.rstrip("/")
        except OSError:
            pass
        return ""

    def update_env_var(self, key: str, value: str) -> None:
        """Atomically update or insert a key=value line in backend/.env."""
        lines: list[str] = []
        found = False
        if ENV_FILE.is_file():
            for raw in ENV_FILE.read_text(encoding="utf-8").splitlines():
                if raw.startswith(f"{key}="):
                    lines.append(f"{key}={value}")
                    found = True
                else:
                    lines.append(raw)
        if not found:
            lines.append(f"{key}={value}")
        tmp = ENV_FILE.with_suffix(".env.tmp")
        tmp.write_text("\n".join(lines) + "\n", encoding="utf-8")
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, ENV_FILE)
        if key == "AUTH_PASSWORD_HASH":
            self.AUTH_PASSWORD_HASH = value
        elif key == "AUTH_USER":
            self.AUTH_USER = value
        elif key == "RESCUE_SECRET":
            self.RESCUE_SECRET = value
        elif key == "RESCUE_GIST_ID":
            self.RESCUE_GIST_ID = value


settings = Settings()
