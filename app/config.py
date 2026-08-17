from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    # Render injects the Postgres URL here. The SQLite default exists so the
    # detection core and its tests run locally without a database server.
    database_url: str = "sqlite:///./trustapp.db"
    app_env: str = "development"

    @property
    def sqlalchemy_url(self) -> str:
        # Render/Heroku hand out "postgres://", SQLAlchemy 2.x wants the
        # explicit driver form.
        if self.database_url.startswith("postgres://"):
            return self.database_url.replace("postgres://", "postgresql+psycopg2://", 1)
        return self.database_url


settings = Settings()
