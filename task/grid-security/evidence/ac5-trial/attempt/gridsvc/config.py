"""Runtime configuration loaded strictly from the environment."""
import base64
import os


def _required(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise RuntimeError(f"{name} is required")
    return value


def _decode_master_key(value: str) -> bytes:
    try:
        raw = base64.b64decode(value.encode("ascii"), validate=True)
    except Exception as exc:
        raise RuntimeError("GRID_MASTER_KEY must be base64") from exc
    if len(raw) != 32:
        raise RuntimeError("GRID_MASTER_KEY must decode to 32 bytes")
    return raw


class Settings:
    def __init__(self) -> None:
        self.database_url = _required("GRID_DATABASE_URL")
        self.redis_url = _required("GRID_REDIS_URL")
        self.export_dir = os.environ.get("GRID_EXPORT_DIR", "/app/exports")
        self.jwt_secret = _required("GRID_JWT_SECRET")
        self.master_key = _decode_master_key(_required("GRID_MASTER_KEY"))
        self.access_ttl_seconds = 900
        self.refresh_ttl_seconds = 60 * 60 * 24 * 14
        self.issuer = os.environ.get("GRID_ISSUER", "grid")
        self.audience = os.environ.get("GRID_AUDIENCE", "grid-api")


settings = Settings()
