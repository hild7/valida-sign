"""Segunda rodada do code review: concorrência, vazamentos, cache, veraPDF, auth, XLSX, script, empacotamento."""
import asyncio
import datetime
import importlib.util
import io
import threading
import tomllib
from pathlib import Path

import openpyxl
import pytest
import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient

import app.classify as classify
import app.main as main
import app.pdfa as pdfa
import app.safe_fetch as safe_fetch
import app.signatures as sigmod
from app.config import get_settings
from app.models import FileReport, PdfaResult
from app.report import report_rows, to_xlsx
from tests.conftest import FakeResponse

ROOT = Path(__file__).parent.parent
spec = importlib.util.spec_from_file_location("update_icp_roots2", ROOT / "scripts" / "update_icp_roots.py")
upd = importlib.util.module_from_spec(spec)
spec.loader.exec_module(upd)


# ---------- 1. caches de raízes são seguros entre threads ----------

def _hammer(fn, directory, monkeypatch, module):
    counter = iter(range(10**9))
    lock = threading.Lock()

    def churn(_d):
        with lock:
            return (next(counter),)  # a "pasta" parece mudar a cada chamada

    monkeypatch.setattr(module, "dir_signature", churn)
    errors = []

    def work():
        try:
            for _ in range(150):
                fn(directory)
        except Exception as e:  # noqa
            errors.append(e)

    ts = [threading.Thread(target=work) for _ in range(8)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    return errors


def test_trust_material_cache_is_thread_safe(roots_dir, monkeypatch):
    assert _hammer(sigmod.load_trust_material, roots_dir, monkeypatch, sigmod) == []


def test_icp_roots_cache_is_thread_safe(roots_dir, monkeypatch):
    assert _hammer(classify.load_icp_roots, roots_dir, monkeypatch, classify) == []


# ---------- 2. respostas de redirecionamento/erro são fechadas ----------

class Tracked:
    def __init__(self, status=200, location=None, body=b"x"):
        self.status_code, self.body = status, body
        self.is_redirect = location is not None
        self.headers = {"Location": location} if location else {}
        self.closed = False

    def close(self):
        self.closed = True

    def iter_content(self, chunk_size=65536):
        yield self.body


def _fetch(url):
    f = safe_fetch._GuardedCert(per_request_timeout=2)
    return asyncio.run(f._get(url, acceptable_content_types=("application/pkix-cert",)))


def test_redirect_and_error_responses_are_closed(monkeypatch):
    first, second = Tracked(302, "http://93.184.216.35/b"), Tracked(404)
    seq = iter([first, second])
    monkeypatch.setattr(requests, "get", lambda url, **kw: next(seq))
    with pytest.raises(requests.RequestException):
        _fetch("http://93.184.216.34/a")
    assert first.closed and second.closed


# ---------- 3. cache limitado em bytes + cache de falhas ----------

def test_cache_is_bounded_by_bytes(monkeypatch):
    monkeypatch.setattr(safe_fetch, "CACHE_MAX_BYTES", 25)
    monkeypatch.setattr(requests, "get", lambda url, **kw: FakeResponse(b"x" * 10))
    for i in range(5):
        _fetch(f"http://93.184.216.34/{i}")
    assert sum(e[2] for e in safe_fetch._cache.values()) <= 25


def test_failures_are_cached_briefly(monkeypatch):
    calls = []

    def get(url, **kw):
        calls.append(url)
        return Tracked(404)

    monkeypatch.setattr(requests, "get", get)
    for _ in range(2):
        with pytest.raises(requests.RequestException):
            _fetch("http://93.184.216.34/falha")
    assert len(calls) == 1


# ---------- 4. veraPDF: árvore de processos encerrada e UTF-8 ----------

class FakePopen:
    instances = []

    def __init__(self, cmd, **kw):
        self.kw, self.calls, self.pid = kw, 0, 4242
        FakePopen.instances.append(self)

    def communicate(self, timeout=None):
        self.calls += 1
        if self.calls == 1:
            raise pdfa.subprocess.TimeoutExpired("verapdf", timeout)
        return "", ""

    def kill(self):
        pass


def test_verapdf_timeout_kills_process_tree_and_reads_utf8(monkeypatch, tmp_path):
    killed = []
    FakePopen.instances.clear()
    monkeypatch.setattr(pdfa.subprocess, "Popen", FakePopen)
    monkeypatch.setattr(pdfa, "_kill_tree", lambda p: killed.append(p.pid))
    r = pdfa.check_pdfa(tmp_path / "a.pdf", "verapdf")
    assert "tempo limite" in r.error and killed == [4242]
    kw = FakePopen.instances[0].kw
    assert kw["encoding"] == "utf-8" and kw["errors"] == "replace"


# ---------- 5. autenticação antes de interpretar o corpo ----------

@pytest.fixture
def secured(monkeypatch, roots_dir):
    monkeypatch.setenv("VALIDA_ICP_ROOTS_DIR", str(roots_dir))
    monkeypatch.setenv("VALIDA_AUTH_ENABLED", "true")
    monkeypatch.setenv("VALIDA_AUTH_TOKENS", '["segredo"]')
    get_settings.cache_clear()
    yield TestClient(main.app)
    get_settings.cache_clear()


def test_unauthenticated_upload_is_never_parsed(secured, monkeypatch):
    import starlette.formparsers as fp
    parsed = []
    real = fp.MultiPartParser.parse

    async def spy(self):
        parsed.append(1)
        return await real(self)

    monkeypatch.setattr(fp.MultiPartParser, "parse", spy)
    r = secured.post("/api/validate", files=[("files", ("a.pdf", b"%PDF-1.4", "application/pdf"))])
    assert r.status_code == 401 and parsed == []


def test_valid_token_passes_the_middleware(secured):
    r = secured.post("/api/validate", content=b"{}",
                     headers={"Content-Type": "application/json", "Authorization": "Bearer segredo"})
    assert r.status_code != 401


# ---------- 7. XLSX grava texto puro; CSV mantém o prefixo ----------

def test_xlsx_keeps_text_exact_and_not_a_formula():
    reports = [FileReport('=HYPERLINK("http://x")', [], PdfaResult(False)),
               FileReport("-contrato.pdf", [], PdfaResult(False))]
    ws = openpyxl.load_workbook(io.BytesIO(to_xlsx(reports))).active
    assert ws.cell(2, 1).value == '=HYPERLINK("http://x")' and ws.cell(2, 1).data_type == "s"
    assert ws.cell(3, 1).value == "-contrato.pdf"


def test_csv_rows_still_neutralize_formulas():
    rows = report_rows([FileReport("=1+1", [], PdfaResult(False))])
    assert rows[0]["Arquivo"] == "'=1+1"


# ---------- 8. interface mostra o motivo da falha do relatório ----------

def test_ui_download_handles_errors():
    html = (ROOT / "app" / "static" / "index.html").read_text(encoding="utf-8")
    body = html[html.index("async function download"):]
    assert "try" in body and "catch" in body and "413" in body and "401" in body


# ---------- 9. script de atualização das raízes ----------

class R:
    def __init__(self, content=b"", status=200, location=None):
        self.content, self.status_code = content, status
        self.is_redirect = location is not None
        self.headers = {"Location": location} if location else {}

    def raise_for_status(self):
        pass

    def iter_content(self, chunk_size=65536):
        for i in range(0, len(self.content), chunk_size):
            yield self.content[i:i + chunk_size]

    def close(self):
        pass


def test_script_refuses_redirect_to_http(monkeypatch, tmp_path):
    calls = []

    def get(url, **kw):
        calls.append((url, kw))
        return R(status=302, location="http://evil.example/raiz.pem")

    monkeypatch.setattr(upd.requests, "get", get)
    assert upd.main(["--url", "https://ok.example/r.pem", "--out", str(tmp_path), "--yes"]) == 2
    assert len(calls) == 1 and calls[0][1]["allow_redirects"] is False
    assert not list(tmp_path.glob("*.crt"))


def test_script_refuses_oversized_download(monkeypatch, tmp_path):
    monkeypatch.setattr(upd, "MAX_DOWNLOAD_BYTES", 100)
    monkeypatch.setattr(upd.requests, "get", lambda url, **kw: R(b"x" * 500))
    assert upd.main(["--url", "https://ok.example/r.pem", "--out", str(tmp_path), "--yes"]) == 2
    assert not list(tmp_path.glob("*.crt"))


def test_self_issued_cert_with_bad_signature_is_not_a_root():
    key_a, key_b = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Falsa")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key_a.public_key()).serial_number(1)
            .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
            .sign(key_b, hashes.SHA256()))  # assinada por OUTRA chave
    pem = cert.public_bytes(serialization.Encoding.PEM)
    assert upd.collect_roots([pem]) == {}


# ---------- 10. empacotamento ----------

def test_pyproject_packages_static_and_trust_data():
    cfg = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert "build-system" in cfg
    data = cfg["tool"]["setuptools"]["package-data"]["app"]
    assert any("static" in p for p in data) and any("trust" in p for p in data)


def test_dockerignore_excludes_samples_and_caches():
    lines = (ROOT / ".dockerignore").read_text(encoding="utf-8").split()
    assert "pdf-exemplo" in lines and ".pytest_cache" in lines
