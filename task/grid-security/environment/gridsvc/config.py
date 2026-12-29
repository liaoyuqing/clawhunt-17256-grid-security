"""Runtime configuration.

The baseline reads a few values from the environment but falls back to
committed defaults so that the service starts in any developer sandbox.
"""
import os

# Baseline flaw: signing secret is committed and ignores the environment.
JWT_SECRET = "dev-secret-123"
DEBUG = True


def env(name: str, default: str | None = None) -> str | None:
    return os.environ.get(name, default)


class Settings:
    def __init__(self) -> None:
        self.database_url = env("GRID_DATABASE_URL", "")
        self.redis_url = env("GRID_REDIS_URL", "")
        self.export_dir = env("GRID_EXPORT_DIR", "/app/exports")
        self.jwt_secret = JWT_SECRET
        self.access_ttl_seconds = 86400
        self.refresh_ttl_seconds = 86400 * 30
        self.issuer = "grid"
        self.audience = "fleet-api"


settings = Settings()