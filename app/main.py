import tempfile
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Request, Response, UploadFile
from fastapi.responses import FileResponse, PlainTextResponse
from pydantic import BaseModel

from app.auth import require_auth
from app.classify import load_icp_roots
from app.config import Settings, get_settings
from app.limits import enforce_limits, read_limited
from app.models import FileReport
from app.pdfa import check_pdfa
from app.report import to_csv, to_xlsx
from app.signatures import PdfUnreadable, validate_signatures

MAX_REPORT_BODY = 5 * 1024 * 1024
STATIC = Path(__file__).parent / "static"

app = FastAPI(title="valida-sign")


def _validate_file(display_name: str, path: Path, settings: Settings) -> FileReport:
    if not display_name.lower().endswith(".pdf"):
        return FileReport(display_name, error="O arquivo não tem extensão .pdf")
    try:
        sigs = validate_signatures(path, settings.icp_roots_dir, settings.revocation_mode,
                                   settings.fetch_timeout_s, settings.other_roots_dir)
    except PdfUnreadable as e:
        return FileReport(display_name, error=str(e))
    except Exception as e:  # falha inesperada num arquivo não derruba o lote
        return FileReport(display_name, error=f"Falha ao validar: {e}")
    return FileReport(display_name, signatures=sigs, pdfa=check_pdfa(path, settings.verapdf_bin))


def validate_batch(files: list[tuple[str, bytes]], settings: Settings) -> list[FileReport]:
    """Grava cada PDF como <uuid>.pdf (o nome do usuário nunca vira caminho)."""
    with tempfile.TemporaryDirectory(prefix="valida-sign-") as tmp:
        jobs = []
        for name, data in files:
            path = Path(tmp) / f"{uuid.uuid4().hex}.pdf"
            path.write_bytes(data)
            jobs.append((name, path))
        with ThreadPoolExecutor(max_workers=max(1, settings.max_concurrency)) as pool:
            return list(pool.map(lambda j: _validate_file(j[0], j[1], settings), jobs))


@app.post("/api/validate", dependencies=[Depends(require_auth)])
def validate(files: list[UploadFile]):
    settings = get_settings()
    enforce_limits(files, settings)
    max_bytes = settings.max_file_size_mb * 1024 * 1024
    loaded = [(f.filename or "sem-nome.pdf", read_limited(f, max_bytes)) for f in files]
    notices = []
    if not load_icp_roots(settings.icp_roots_dir):
        notices.append(
            "Nenhuma raiz ICP-Brasil carregada: toda assinatura aparecerá como avançada. "
            "Instale as raízes (scripts/update_icp_roots.py).")
    return {"reports": [asdict(r) for r in validate_batch(loaded, settings)], "notices": notices}


class ReportRequest(BaseModel):
    reports: list[FileReport]


async def _limit_body(request: Request) -> None:
    if len(await request.body()) > MAX_REPORT_BODY:
        raise HTTPException(status_code=413, detail="Corpo da requisição grande demais")


_FORMATS = {
    "csv": (to_csv, "text/csv; charset=utf-8", "relatorio-validacao.csv"),
    "xlsx": (to_xlsx,
             "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
             "relatorio-validacao.xlsx"),
}


@app.post("/api/report/{fmt}", dependencies=[Depends(require_auth), Depends(_limit_body)])
def report(fmt: str, body: ReportRequest):
    if fmt not in _FORMATS:
        raise HTTPException(status_code=404, detail="Formato desconhecido")
    build, media_type, filename = _FORMATS[fmt]
    return Response(content=build(body.reports), media_type=media_type,
                    headers={"Content-Disposition": f'attachment; filename="{filename}"'})


@app.get("/healthz", response_class=PlainTextResponse)
def healthz():
    return "ok"


@app.get("/")
def index():
    return FileResponse(STATIC / "index.html")
