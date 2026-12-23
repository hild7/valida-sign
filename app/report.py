import csv
import io
import re

import openpyxl

from app.models import FileReport, PdfaResult, SignatureKind, SignatureResult, SignatureStatus

COLUMNS = ["Arquivo", "Assinatura", "Signatário", "Situação", "Tipo", "Motivo", "Aviso",
           "Data da assinatura", "PDF/A", "Erro"]

_STATUS = {
    SignatureStatus.VALIDA: "Válida",
    SignatureStatus.INVALIDA: "Inválida",
    SignatureStatus.INDETERMINADA: "Indeterminada",
    SignatureStatus.VALIDA_REVOGACAO_NAO_VERIFICADA: "Válida (revogação não verificada)",
    SignatureStatus.VALIDA_COM_ALTERACOES_POSTERIORES: "Válida (arquivo alterado após a assinatura)",
}
_KIND = {SignatureKind.QUALIFICADA: "Qualificada", SignatureKind.AVANCADA: "Avançada"}


_ILLEGAL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
MAX_CELL = 32000  # limite do Excel: 32767


def _clean(value) -> str:
    return "" if value is None else _ILLEGAL.sub("", str(value))[:MAX_CELL]


def _safe(value) -> str:
    """CSV: neutraliza injeção de fórmula com apóstrofo (o CSV não tem tipo de célula)."""
    text = _clean(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def _pdfa_text(p: PdfaResult | None) -> str:
    if p is None or p.error:
        return ""
    return (p.part or "Sim") if p.is_pdfa else "Não"


def _row(report: FileReport, s: SignatureResult | None, clean=None) -> dict:
    clean = clean or _safe
    errors = [e for e in (report.error, report.pdfa.error if report.pdfa else None) if e]
    row = {
        "Arquivo": report.filename,
        "Assinatura": s.field_name if s else "",
        "Signatário": s.signer if s else "",
        "Situação": _STATUS[s.status] if s else ("" if report.error else "Sem assinatura"),
        "Tipo": _KIND.get(s.kind, "") if s else "",
        "Motivo": (s.reason or "") if s else "",
        "Aviso": (s.warning or "") if s else "",
        "Data da assinatura": (s.signed_at or "") if s else "",
        "PDF/A": _pdfa_text(report.pdfa),
        "Erro": "; ".join(errors),
    }
    return {k: clean(v) for k, v in row.items()}


def report_rows(reports: list[FileReport], clean=None) -> list[dict]:
    rows = []
    for rep in reports:
        if rep.signatures:
            rows.extend(_row(rep, s, clean) for s in rep.signatures)
        else:
            rows.append(_row(rep, None, clean))
    return rows


def to_csv(reports: list[FileReport]) -> bytes:
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=COLUMNS, delimiter=";", lineterminator="\r\n")
    writer.writeheader()
    writer.writerows(report_rows(reports))
    return b"\xef\xbb\xbf" + buf.getvalue().encode("utf-8")


def to_xlsx(reports: list[FileReport]) -> bytes:
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Validação"
    ws.append(COLUMNS)
    for row in report_rows(reports, clean=_clean):
        ws.append([row[c] for c in COLUMNS])
        for cell in ws[ws.max_row]:
            if isinstance(cell.value, str):
                cell.data_type = "s"  # texto puro: nunca fórmula, sem apóstrofo no dado
    out = io.BytesIO()
    wb.save(out)
    return out.getvalue()
