from pathlib import Path
from pydantic_settings import BaseSettings


REPO_ROOT = Path(__file__).resolve().parents[3]
BACKEND_DIR = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    app_name: str = "NEXUS DPI API"
    app_version: str = "2.0.0"
    database_url: str = f"sqlite:///{(BACKEND_DIR / 'nexus_dpi.db').as_posix()}"
    ipc_host: str = "127.0.0.1"
    ipc_port: int = 9100
    log_level: str = "INFO"

    repo_root: Path = REPO_ROOT
    test_data_dir: Path = REPO_ROOT / "test-data"
    captures_dir: Path = REPO_ROOT / "captures"
    nexus_dpi_exe: Path = REPO_ROOT / "build" / "dpi-engine" / "nexus_dpi.exe"
    dpi_simple_exe: Path = REPO_ROOT / "build" / "dpi_simple.exe"
    dpi_mt_exe: Path = REPO_ROOT / "build" / "dpi_mt.exe"

    cors_origins: list[str] = [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:3000",
        "http://127.0.0.1:3000",
    ]

    model_config = {"env_prefix": "NEXUS_"}


settings = Settings()
