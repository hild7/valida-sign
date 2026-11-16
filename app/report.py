import csv
import io

import openpyxl

from app.models import FileReport, PdfaResult, SignatureKind, SignatureResult, SignatureStatus

COLUMNS = ["Arquivo", "Assinatura", "Signatário", "Situação", "Tipo", "Motivo", "Aviso",
           "Data da assinatura", "PDF/A", "Erro"]

_STATUS = {
    SignatureStatus.VALIDA: "Válida",
    SignatureStatus.INVALIDA: "Inválida",
    SignatureStatus.VALIDA_REVOGACAO_NAO_VERIFICADA: "Válida (revogação não verificada)",
    SignatureStatus.VALIDA_COM_ALTERACOES_POSTERIORES: "Válida (arquivo alterado após a assinatura)",
}
_KIND = {SignatureKind.QUALIFICADA: "Qualificada", SignatureKind.AVANCADA: "Avançada"}


def _safe(value) -> str:
    """Neutraliza injeção de fórmula em planilhas."""
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def _pdfa_text(p: PdfaResult | None) -> str:
    if p is None or p.error:
        return ""
    return (p.part or "Sim") if p.is_pdfa else "Não"


def _row(report: FileReport, s: SignatureResult | None) -> dict:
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
    return {k: _safe(v) for k, v in row.items()}


def report_rows(reports: list[FileReport]) -> list[dict]:
    rows = []
    for rep in reports:
        if rep.signatures:
            rows.extend(_row(rep, s) for s in rep.signatures)
        else:
            rows.append(_row(rep, None))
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
    for row in report_rows(reports):
        ws.append([row[c] for c in COLUMNS])
    out = io.BytesIO()
    wb.save(out)
    return out.getvalue()
