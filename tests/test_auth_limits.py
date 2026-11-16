import pytest
from fastapi import Depends, FastAPI, UploadFile
from fastapi.testclient import TestClient

from app.auth import require_auth
from app.config import get_settings
from app.limits import enforce_limits, read_limited


@pytest.fixture
def client(monkeypatch):
    app = FastAPI()

    @app.post("/x", dependencies=[Depends(require_auth)])
    def x(files: list[UploadFile]):
        s = get_settings()
        enforce_limits(files, s)
        for f in files:
            read_limited(f, s.max_file_size_mb * 1024 * 1024)
        return {"n": len(files)}

    def make(**env):
        for k, v in env.items():
            monkeypatch.setenv(f"VALIDA_{k.upper()}", v)
        get_settings.cache_clear()
        return TestClient(app)

    yield make
    get_settings.cache_clear()


def up(n=1, size=10):
    return [("files", (f"f{i}.pdf", b"x" * size, "application/pdf")) for i in range(n)]


def test_auth_disabled_lets_through(client):
    assert client().post("/x", files=up()).status_code == 200


def test_auth_enabled_without_token_is_401(client):
    c = client(auth_enabled="true", auth_tokens='["tok"]')
    assert c.post("/x", files=up()).status_code == 401


def test_auth_wrong_token_is_401(client):
    c = client(auth_enabled="true", auth_tokens='["tok"]')
    r = c.post("/x", files=up(), headers={"Authorization": "Bearer errado"})
    assert r.status_code == 401


def test_auth_right_token_is_200(client):
    c = client(auth_enabled="true", auth_tokens='["tok"]')
    r = c.post("/x", files=up(), headers={"Authorization": "Bearer tok"})
    assert r.status_code == 200


def test_auth_enabled_with_no_tokens_rejects_everyone(client):
    c = client(auth_enabled="true")
    r = c.post("/x", files=up(), headers={"Authorization": "Bearer "})
    assert r.status_code == 401


def test_batch_over_limit_is_413_in_portuguese(client):
    c = client(max_files_per_batch="2")
    assert c.post("/x", files=up(2)).status_code == 200
    r = c.post("/x", files=up(3))
    assert r.status_code == 413
    assert "arquivos" in r.json()["detail"]


def test_file_over_size_limit_is_413(client):
    c = client(max_file_size_mb="1")
    assert c.post("/x", files=up(1, 1024 * 1024)).status_code == 200
    r = c.post("/x", files=up(1, 1024 * 1024 + 1))
    assert r.status_code == 413
    assert "MB" in r.json()["detail"]
