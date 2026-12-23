import hashlib
import logging
import tempfile
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Request, Response, UploadFile
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel

from app.auth import is_authorized, require_auth
from app.classify import load_icp_roots
from app.config import Settings, get_settings
from app.limits import ByteBudget, copy_limited, enforce_limits
from app.models import FileReport, PdfaResult
from app.pdfa import check_pdfa
from app.report import to_csv, to_html, to_xlsx
from app.signatures import PdfUnreadable, validate_signatures

logger = logging.getLogger("valida_sign")

MB = 1024 * 1024
MAX_REPORT_BODY = 5 * MB
STATIC = Path(__file__).parent / "static"


@asynccontextmanager
async def lifespan(_app: FastAPI):
    if not get_settings().auth_enabled:
        logger.warning("Login desligado: qualquer pessoa com acesso à rede pode usar a "
                       "aplicação (ligue com VALIDA_AUTH_ENABLED=true).")
    yield


app = FastAPI(title="valida-sign", lifespan=lifespan)


@app.middleware("http")
async def limit_request_size(request: Request, call_next):
    """Autentica e confere o Content-Length antes de qualquer leitura/interpretação do corpo."""
    if request.method == "POST":
        path = request.url.path
        if path.startswith("/api/") and not is_authorized(request.headers):
            return JSONResponse({"detail": "Não autorizado"}, status_code=401)
        limit = None
        if path == "/api/validate":
            limit = (get_settings().max_batch_size_mb + 1) * MB  # +1 MB de overhead do multipart
        elif path.startswith("/api/report/"):
            limit = MAX_REPORT_BODY
        if limit is not None:
            length = request.headers.get("content-length")
            if length is None:
                return JSONResponse({"detail": "Content-Length obrigatório"}, status_code=411)
            if not length.isdigit() or int(length) > limit:
                return JSONResponse({"detail": "Corpo da requisição grande demais"},
                                    status_code=413)
    return await call_next(request)


_pool: ThreadPoolExecutor | None = None
_pool_lock = threading.Lock()


def get_pool(settings: Settings) -> ThreadPoolExecutor:
    """Pool único do processo: limita a validação paralela mesmo com várias requisições."""
    global _pool
    with _pool_lock:
        if _pool is None:
            _pool = ThreadPoolExecutor(max_workers=max(1, settings.max_concurrency),
                                       thread_name_prefix="valida")
        return _pool


def _validate_file(display_name: str, path: Path, settings: Settings) -> FileReport:
    """Valida e registra o que identifica o documento numa auditoria."""
    report = _check_file(display_name, path, settings)
    with open(path, "rb") as fh:
        report.sha256 = hashlib.file_digest(fh, "sha256").hexdigest()
    report.size = path.stat().st_size
    report.validated_at = datetime.now(timezone.utc).isoformat()
    return report


def _check_file(display_name: str, path: Path, settings: Settings) -> FileReport:
    if not display_name.lower().endswith(".pdf"):
        return FileReport(display_name, error="O arquivo não tem extensão .pdf")
    try:
        sigs = validate_signatures(path, settings.icp_roots_dir, settings.revocation_mode,
                                   settings.fetch_timeout_s, settings.other_roots_dir)
    except PdfUnreadable as e:
        return FileReport(display_name, error=str(e))
    except Exception:  # falha inesperada num arquivo não derruba o lote
        logger.exception("falha ao validar %s", path.name)
        return FileReport(display_name, error="Falha inesperada ao validar este arquivo")
    try:
        pdfa = check_pdfa(path, settings.verapdf_bin)
    except Exception:
        logger.exception("falha na verificação PDF/A de %s", path.name)
        pdfa = PdfaResult(False, error="veraPDF falhou ao analisar o arquivo")
    return FileReport(display_name, signatures=sigs, pdfa=pdfa)


def validate_batch(jobs: list[tuple[str, Path]], settings: Settings) -> list[FileReport]:
    return list(get_pool(settings).map(lambda j: _validate_file(j[0], j[1], settings), jobs))


@app.post("/api/validate", dependencies=[Depends(require_auth)])
def validate(files: list[UploadFile]):
    """Cada PDF vai para disco como <uuid>.pdf (o nome do usuário nunca vira caminho)."""
    settings = get_settings()
    enforce_limits(files, settings)
    max_bytes = settings.max_file_size_mb * MB
    budget = ByteBudget(settings.max_batch_size_mb * MB)
    with tempfile.TemporaryDirectory(prefix="valida-sign-") as tmp:
        jobs = []
        for f in files:
            path = Path(tmp) / f"{uuid.uuid4().hex}.pdf"
            copy_limited(f, path, max_bytes, budget)
            jobs.append((f.filename or "sem-nome.pdf", path))
        reports = validate_batch(jobs, settings)
    notices = []
    if not load_icp_roots(settings.icp_roots_dir):
        notices.append(
            "Nenhuma raiz ICP-Brasil carregada: toda assinatura aparecerá como avançada. "
            "Instale as raízes (scripts/update_icp_roots.py).")
    return {"reports": [asdict(r) for r in reports], "notices": notices}


class ReportRequest(BaseModel):
    reports: list[FileReport]


_FORMATS = {
    "html": (to_html, "text/html; charset=utf-8", "relatorio-conformidade.html"),
    "csv": (to_csv, "text/csv; charset=utf-8", "relatorio-validacao.csv"),
    "xlsx": (to_xlsx,
             "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
             "relatorio-validacao.xlsx"),
}


@app.post("/api/report/{fmt}", dependencies=[Depends(require_auth)])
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
