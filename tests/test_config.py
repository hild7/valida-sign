from app.config import Settings, get_settings


def test_defaults(monkeypatch):
    for k in ("VALIDA_AUTH_ENABLED", "VALIDA_MAX_FILES_PER_BATCH"):
        monkeypatch.delenv(k, raising=False)
    s = Settings(_env_file=None)
    assert s.auth_enabled is False
    assert s.max_files_per_batch == 50
    assert s.max_file_size_mb == 100
    assert s.fetch_timeout_s == 10
    assert s.max_concurrency == 4
    assert s.revocation_mode == "soft-fail"


def test_env_override(monkeypatch):
    monkeypatch.setenv("VALIDA_MAX_FILES_PER_BATCH", "3")
    monkeypatch.setenv("VALIDA_AUTH_TOKENS", '["a","b"]')
    s = Settings(_env_file=None)
    assert s.max_files_per_batch == 3
    assert s.auth_tokens == ["a", "b"]


def test_get_settings_is_cached():
    assert get_settings() is get_settings()


def test_paths_defaults(monkeypatch):
    monkeypatch.delenv("VALIDA_VERAPDF_BIN", raising=False)
    monkeypatch.delenv("VALIDA_ICP_ROOTS_DIR", raising=False)
    s = Settings(_env_file=None)
    assert s.verapdf_bin == "verapdf"
    assert s.icp_roots_dir.name == "icp_brasil"
