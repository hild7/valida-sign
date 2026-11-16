import hashlib
import importlib.util
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization

from tests.pdfgen import Cert

spec = importlib.util.spec_from_file_location(
    "update_icp_roots", Path(__file__).parent.parent / "scripts" / "update_icp_roots.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


class Resp:
    status_code = 200
    is_redirect = False
    headers: dict = {}

    def __init__(self, content):
        self.content = content

    def raise_for_status(self):
        pass

    def iter_content(self, chunk_size=65536):
        for i in range(0, len(self.content), chunk_size):
            yield self.content[i:i + chunk_size]

    def close(self):
        pass


@pytest.fixture
def root():
    return Cert("Raiz Nova")


@pytest.fixture
def serve(monkeypatch, root):
    calls = []

    def fake_get(url, **kw):
        calls.append(url)
        return Resp(root.pem)

    monkeypatch.setattr(mod.requests, "get", fake_get)
    return calls


def test_http_url_is_rejected(serve, tmp_path):
    assert mod.main(["--url", "http://exemplo/raiz.pem", "--out", str(tmp_path), "--yes"]) == 2
    assert serve == [] and not list(tmp_path.glob("*.crt"))


def test_without_yes_or_hash_nothing_is_written(serve, tmp_path, capsys):
    assert mod.main(["--url", "https://exemplo/raiz.pem", "--out", str(tmp_path)]) == 2
    assert not list(tmp_path.glob("*.crt"))
    assert hashlib.sha256  # impressões digitais foram impressas para conferência
    assert "--yes" in capsys.readouterr().err


def test_wrong_sha256_is_rejected(serve, tmp_path):
    rc = mod.main(["--url", "https://exemplo/raiz.pem", "--out", str(tmp_path),
                   "--sha256", "0" * 64])
    assert rc == 2 and not list(tmp_path.glob("*.crt"))


def test_right_sha256_is_accepted(serve, root, tmp_path):
    fp = hashlib.sha256(root.cert.public_bytes(serialization.Encoding.DER)).hexdigest()
    rc = mod.main(["--url", "https://exemplo/raiz.pem", "--out", str(tmp_path), "--sha256", fp])
    assert rc == 0 and len(list(tmp_path.glob("*.crt"))) == 1


def test_clean_removes_old_roots(serve, tmp_path):
    (tmp_path / "velha.crt").write_bytes(Cert("Velha").pem)
    rc = mod.main(["--url", "https://exemplo/raiz.pem", "--out", str(tmp_path), "--yes", "--clean"])
    assert rc == 0
    assert not (tmp_path / "velha.crt").exists() and len(list(tmp_path.glob("*.crt"))) == 1
