import io
import tempfile
from pathlib import Path

import openpyxl
import pytest
from fastapi.testclient import TestClient

import app.main as main
from app.config import get_settings

pytestmark = pytest.mark.usefixtures("crl_server")


@pytest.fixture
def client(monkeypatch, roots_dir):
    def make(**env):
        monkeypatch.setenv("VALIDA_ICP_ROOTS_DIR", str(roots_dir))
        monkeypatch.setenv("VALIDA_VERAPDF_BIN", "verapdf-inexistente-xyz")
        for k, v in env.items():
            monkeypatch.setenv(f"VALIDA_{k.upper()}", v)
        get_settings.cache_clear()
        return TestClient(main.app)

    yield make
    get_settings.cache_clear()


def up(*items):
    return [("files", (name, data, "application/pdf")) for name, data in items]


def test_validate_signed_pdf_returns_report(client, signed_pdf):
    r = client().post("/api/validate", files=up(("a.pdf", signed_pdf.read_bytes())))
    assert r.status_code == 200
    [rep] = r.json()["reports"]
    assert rep["filename"] == "a.pdf"
    assert rep["signatures"][0]["status"] == "VALIDA"
    assert rep["signatures"][0]["kind"] == "QUALIFICADA"
    assert "veraPDF" in rep["pdfa"]["error"]


def test_one_bad_file_does_not_break_batch(client, signed_pdf, fake_pdf, encrypted_pdf):
    r = client().post("/api/validate", files=up(
        ("ok.pdf", signed_pdf.read_bytes()), ("fake.pdf", fake_pdf.read_bytes()),
        ("enc.pdf", encrypted_pdf.read_bytes())))
    reps = r.json()["reports"]
    assert [x["filename"] for x in reps] == ["ok.pdf", "fake.pdf", "enc.pdf"]
    assert reps[0]["error"] is None
    assert reps[1]["error"] and reps[2]["error"]


def test_non_pdf_extension_reports_error(client):
    r = client().post("/api/validate", files=up(("nota.txt", b"oi")))
    [rep] = r.json()["reports"]
    assert "pdf" in rep["error"].lower()


def test_duplicate_filenames_both_reported(client, signed_pdf, unsigned_pdf):
    r = client().post("/api/validate", files=up(
        ("mesmo.pdf", signed_pdf.read_bytes()), ("mesmo.pdf", unsigned_pdf.read_bytes())))
    reps = r.json()["reports"]
    assert [x["filename"] for x in reps] == ["mesmo.pdf", "mesmo.pdf"]
    assert len(reps[0]["signatures"]) == 1 and reps[1]["signatures"] == []


@pytest.fixture
def tempdirs(monkeypatch):
    created = []
    real = tempfile.TemporaryDirectory

    def recording(*a, **k):
        td = real(*a, **k)
        created.append(Path(td.name))
        return td

    monkeypatch.setattr(main.tempfile, "TemporaryDirectory", recording)
    return created


def test_temp_files_removed_after_request(client, signed_pdf, tempdirs):
    client().post("/api/validate", files=up(("a.pdf", signed_pdf.read_bytes())))
    assert tempdirs and not any(p.exists() for p in tempdirs)


def test_path_traversal_filename_is_safe(client, unsigned_pdf, tempdirs):
    name = "../../x.pdf"
    r = client().post("/api/validate", files=up((name, unsigned_pdf.read_bytes())))
    assert r.json()["reports"][0]["filename"] == name
    assert not (tempdirs[0] / name).resolve().exists()
    assert not (tempdirs[0].parent / "x.pdf").exists()


def _sample_report(client):
    return client().post("/api/validate", files=up(("a.pdf", b"nao pdf"))).json()


def test_report_csv_and_xlsx_download(client, signed_pdf):
    c = client()
    payload = c.post("/api/validate", files=up(("á.pdf", signed_pdf.read_bytes()))).json()
    r = c.post("/api/report/csv", json=payload)
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/csv")
    assert "attachment" in r.headers["content-disposition"]
    assert "á.pdf" in r.content.decode("utf-8-sig")
    r = c.post("/api/report/xlsx", json=payload)
    assert r.status_code == 200
    assert "spreadsheetml" in r.headers["content-type"]
    assert openpyxl.load_workbook(io.BytesIO(r.content)).active.cell(2, 1).value == "á.pdf"


def test_report_unknown_format_is_404(client):
    assert client().post("/api/report/exe", json={"reports": []}).status_code == 404


def test_report_endpoint_requires_auth_and_size_limit(client):
    c = client(auth_enabled="true", auth_tokens='["tok"]')
    assert c.post("/api/report/csv", json={"reports": []}).status_code == 401
    h = {"Authorization": "Bearer tok"}
    assert c.post("/api/report/csv", json={"reports": []}, headers=h).status_code == 200
    big = {"reports": [{"filename": "x" * (6 * 1024 * 1024)}]}
    assert c.post("/api/report/csv", json=big, headers=h).status_code == 413


def test_limit_exceeded_returns_413(client, unsigned_pdf):
    c = client(max_files_per_batch="1")
    r = c.post("/api/validate", files=up(("a.pdf", b"x"), ("b.pdf", b"x")))
    assert r.status_code == 413


def test_auth_enabled_requires_token(client, unsigned_pdf):
    c = client(auth_enabled="true", auth_tokens='["tok"]')
    files = up(("a.pdf", unsigned_pdf.read_bytes()))
    assert c.post("/api/validate", files=files).status_code == 401
    assert c.post("/api/validate", files=files,
                  headers={"Authorization": "Bearer tok"}).status_code == 200


def test_healthz_and_index(client):
    c = client()
    assert c.get("/healthz").text == "ok"
    r = c.get("/")
    assert r.status_code == 200 and "<html" in r.text.lower()


def test_no_notice_when_roots_loaded(client, unsigned_pdf):
    r = client().post("/api/validate", files=up(("a.pdf", unsigned_pdf.read_bytes())))
    assert r.json()["notices"] == []


def test_notice_when_no_icp_roots_loaded(client, unsigned_pdf, tmp_path):
    empty = tmp_path / "vazio"
    empty.mkdir()
    r = client(icp_roots_dir=str(empty)).post(
        "/api/validate", files=up(("a.pdf", unsigned_pdf.read_bytes())))
    [notice] = r.json()["notices"]
    assert "ICP-Brasil" in notice and "avançada" in notice


def test_other_roots_dir_is_wired_to_validation(client, write, tmp_path, crl_server):
    from tests.conftest import CRL_URL
    from tests.pdfgen import Cert, base_pdf, sign
    gov = Cert("Raiz Gov Teste")
    crl_server.add_issuer("http://93.184.216.34/gov.crl", gov)
    other = tmp_path / "other2"
    other.mkdir()
    (other / "gov.crt").write_bytes(gov.pem)
    pdf = sign(base_pdf(), Cert("Cidadao", issuer=gov, crl_url="http://93.184.216.34/gov.crl"))
    r = client(other_roots_dir=str(other)).post("/api/validate", files=up(("g.pdf", pdf)))
    [sig] = r.json()["reports"][0]["signatures"]
    assert sig["kind"] == "AVANCADA" and "fora da ICP" not in (sig["warning"] or "")
