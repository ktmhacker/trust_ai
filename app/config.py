from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    # Render injects the Postgres URL here. The SQLite default exists so the
    # detection core and its tests run locally without a database server.
    database_url: str = "sqlite:///./trustapp.db"
    app_env: str = "development"

    # Observability
    log_level: str = "INFO"
    json_logs: bool = True

    # Rate limiting (per client, sliding window)
    rate_limit_requests: int = 60
    rate_limit_window_seconds: float = 60.0

    # Honour X-Forwarded-For when identifying the client. Only safe when a
    # reverse proxy we control actually sets it — otherwise a caller forges the
    # header, gets a fresh quota per request, and the limiter does nothing.
    # Render terminates TLS in front of us, so it is enabled there via env.
    trust_proxy: bool = False

    # Threat-intel cache lifetime. The data changes only on redeploy, which
    # invalidates the cache explicitly; this is the safety net.
    intel_cache_ttl_seconds: float = 300.0

    # Run `alembic upgrade head` during application startup. Convenient on
    # Render's free tier, which offers no shell or release phase. Turn off where
    # migrations are run as a separate deploy step.
    run_migrations_on_startup: bool = True

    # Seed the catalogue at boot. Same reasoning.
    seed_on_startup: bool = True

    # Comma-separated allowed CORS origins. Empty means same-origin only, which
    # is correct here: the frontend is served by this app.
    cors_origins: str = ""

    @property
    def is_production(self) -> bool:
        return self.app_env.strip().lower() == "production"

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def sqlalchemy_url(self) -> str:
        # Render/Heroku hand out "postgres://", SQLAlchemy 2.x wants the
        # explicit driver form.
        if self.database_url.startswith("postgres://"):
            return self.database_url.replace("postgres://", "postgresql+psycopg2://", 1)
        return self.database_url

    @property
    def is_sqlite(self) -> bool:
        return self.sqlalchemy_url.startswith("sqlite")


settings = Settings()
