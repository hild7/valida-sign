from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="VALIDA_")

    auth_enabled: bool = False
    auth_tokens: list[str] = []
    max_files_per_batch: int = 50
    max_file_size_mb: int = 100
    max_batch_size_mb: int = 500
    fetch_timeout_s: int = 10
    max_concurrency: int = 4
    verapdf_bin: str = "verapdf"
    icp_roots_dir: Path = Path(__file__).parent / "trust" / "icp_brasil"
    other_roots_dir: Path = Path(__file__).parent / "trust" / "other"
    revocation_mode: Literal["soft-fail", "require"] = "soft-fail"


@lru_cache
def get_settings() -> Settings:
    return Settings()
