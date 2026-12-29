"""Runtime configuration (hardened).

Secrets are required from the environment and never committed. The service
refuses to start when a required signing or key-encryption value is missing.
"""
import base64
import os


def _require(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise RuntimeError("missing required environment variable: " + name)
    return value


def _require_key32(name: str) -> bytes:
    raw = base64.b64decode(_require(name))
    if len(raw) != 32:
        raise RuntimeError(name + " must decode to exactly 32 bytes")
    return raw


class Settings:
    def __init__(self) -> None:
        self.database_url = _require("GRID_DATABASE_URL")
        self.redis_url = _require("GRID_REDIS_URL")
        self.jwt_secret = _require("GRID_JWT_SECRET")
        self.master_key = _require_key32("GRID_MASTER_KEY")
        self.issuer = os.environ.get("GRID_ISSUER", "grid")
        self.audience = os.environ.get("GRID_AUDIENCE", "grid-api")
        self.export_dir = os.environ.get("GRID_EXPORT_DIR", "/app/exports")
        self.access_ttl_seconds = 900
        self.refresh_ttl_seconds = 7 * 86400
        self.jwt_algorithm = "HS256"
        self.password_iterations = 200000
        self.webhook_tolerance_seconds = 300
        self.webhook_rate_limit = 60
        self.webhook_rate_window_seconds = 60
        self.nonce_ttl_seconds = 600
        self.export_ttl_seconds = 86400
        self.stale_account_days = 90


settings = Settings()
