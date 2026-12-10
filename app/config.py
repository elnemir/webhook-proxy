import re
from functools import lru_cache

import httpx
from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


ADMIN_SESSION_COOKIE = "relay_admin_session"
RESERVED_NAMESPACES = {"admin", "healthz", "static"}
PUBLIC_PATH = re.compile(r"/(?:[A-Za-z0-9._~-]+/)*[A-Za-z0-9._~-]*")


def validate_target(value: str) -> str:
    value = value.strip()
    if any(ord(char) <= 32 or ord(char) == 127 for char in value) or "#" in value or chr(92) in value:
        raise ValueError("Укажите URL без пробелов, управляющих символов и фрагмента")
    try:
        url = httpx.URL(value)
        valid_port = url.port is None or 1 <= url.port <= 65535
        if url.scheme in {"http", "https"} and url.host and not url.userinfo and valid_port:
            return str(url)
    except httpx.InvalidURL:
        pass
    raise ValueError("Укажите абсолютный HTTP(S) URL без логина и пароля")


def validate_public_path(value: str) -> str:
    path = value.strip()
    segments = path.split("/")[1:]
    if (len(path) > 1024 or not PUBLIC_PATH.fullmatch(path)
            or segments[0] in RESERVED_NAMESPACES or any(part in {".", ".."} for part in segments)):
        raise ValueError("Укажите путь от /, например /payments или /hooks/orders, без параметров и фрагмента")
    return path


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    target_url: str = "http://localhost:9000/webhook"
    public_base_url: str = ""
    admin_password: SecretStr = Field(min_length=1)
    admin_cookie_secure: bool = True
    secret_path: SecretStr = SecretStr("")
    api_key: SecretStr = SecretStr("")
    trusted_proxy_ips: str = ""
    listen_host: str = "0.0.0.0"
    listen_port: int = Field(8000, ge=1, le=65535)
    timeout_seconds: float = Field(30, gt=0, allow_inf_nan=False)
    max_history: int = Field(1000, ge=1)
    max_body_store_bytes: int = Field(102400, ge=0)
    rate_limit_per_minute: int = Field(120, ge=0)
    db_path: str = "/app/data/history.db"

    @field_validator("target_url")
    @classmethod
    def check_target(cls, value: str) -> str:
        return validate_target(value)


    @field_validator("public_base_url")
    @classmethod
    def check_public_base_url(cls, value: str) -> str:
        value = value.strip()
        if not value:
            return ""
        url = httpx.URL(validate_target(value))
        if url.raw_path != b"/":
            raise ValueError("PUBLIC_BASE_URL должен содержать только схему, домен и при необходимости порт")
        return str(url).removesuffix("/")


@lru_cache
def get_settings() -> Settings:
    return Settings()
