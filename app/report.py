import base64
import csv
import hashlib
import html
import io
import os
import re
from datetime import datetime, timedelta, timezone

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


_BRASILIA = timezone(timedelta(hours=-3))  # sem horário de verão desde 2019
_SCRIPT = "document.getElementById('print').onclick=function(){window.print()}"
_SCRIPT_HASH = base64.b64encode(hashlib.sha256(_SCRIPT.encode()).digest()).decode()
_STYLE = """
body{font:13px/1.5 Arial,sans-serif;color:#1d2330;max-width:800px;margin:0 auto;padding:16px}
header{background:#0a1d40;color:#fff;padding:14px 18px}h1{font-size:20px;margin:0}
h2{font-size:15px;background:#1351b4;color:#fff;padding:7px 12px;margin:18px 0 6px}
h3{font-size:13px;background:#86a6e2;color:#fff;padding:5px 12px;margin:10px 0 4px}
table{border-collapse:collapse;width:100%}th,td{text-align:left;vertical-align:top;padding:2px 12px}
th{width:190px}td{overflow-wrap:anywhere}footer{margin-top:24px;font-size:11px;color:#5b6475}
button{margin:12px 0;padding:8px 14px}
h2.doc{background:#0a1d40;border-left:8px solid #f2b705;margin-top:12px;overflow-wrap:anywhere}
@page{margin:14mm 12mm 16mm;@bottom-right{content:"Página " counter(page) " de " counter(pages);
  font:10px Arial,sans-serif;color:#5b6475}}
section+section{border-top:4px dashed #0a1d40;margin-top:36px;padding-top:24px}
@media print{button{display:none}body{max-width:none;padding:0}*{print-color-adjust:exact;
-webkit-print-color-adjust:exact}section+section{break-before:page;border-top:0;margin:0;padding:0}h2,h3{break-after:avoid}
table{break-inside:avoid}}
"""


def _when(iso: str | None) -> str:
    if not iso:
        return ""
    try:
        moment = datetime.fromisoformat(iso)
        if moment.tzinfo is None:
            return iso
        return moment.astimezone(_BRASILIA).strftime("%d/%m/%Y %H:%M:%S") + " (Brasília)"
    except (ValueError, OverflowError):
        return iso


def _table(rows) -> str:
    """Linhas (rótulo, valor); valores vazios são omitidos e tudo é escapado."""
    return "<table>" + "".join(
        f"<tr><th>{html.escape(k)}</th><td>{html.escape(_clean(v))}</td></tr>"
        for k, v in rows if v not in (None, "")) + "</table>"


def _signer_name(s: SignatureResult) -> str:
    return re.sub(r":\d{11}\b", "", s.signer)  # o CN do e-CPF traz o CPF completo


def _signature_html(s: SignatureResult) -> str:
    signed = _when(s.signed_at)
    if signed and s.time_source:
        signed += f" — {s.time_source}"
    out = [f"<h2>{html.escape(_clean(_signer_name(s)))}</h2>", _table([
        ("Assinatura", s.field_name), ("CPF", s.cpf), ("Situação", _STATUS[s.status]),
        ("Tipo", _KIND.get(s.kind)), ("Data da assinatura", signed),
        ("Motivo", s.reason), ("Aviso", s.warning)])]
    if s.cert_serial:
        out += ["<h3>Certificado do assinante</h3>", _table([
            ("Número de série", s.cert_serial), ("Emissor", s.cert_issuer),
            ("Válido de", _when(s.cert_valid_from)), ("Válido até", _when(s.cert_valid_to)),
            ("Cadeia de certificação", " → ".join(
                re.sub(r":\d{11}\b", "", n) for n in s.chain) if s.chain else "não estabelecida")])]
    return "".join(out)


def _document_html(r: FileReport, number: int, total: int) -> str:
    pdfa = _pdfa_text(r.pdfa) or (r.pdfa.error if r.pdfa else None)
    title = html.escape(_clean(f"Documento {number} de {total} · {r.filename}"))
    out = ["<section>", f'<h2 class="doc">{title}</h2>', _table([
        ("Nome do arquivo", r.filename), ("SHA-256 do arquivo", r.sha256),
        ("Tamanho", None if r.size is None else f"{r.size} bytes"),
        ("Data da validação", _when(r.validated_at)), ("PDF/A", pdfa),
        ("Quantidade de assinaturas", None if r.error else str(len(r.signatures))),
        ("Erro", r.error),
        ("Situação", "Sem assinatura" if not r.signatures and not r.error else None)])]
    out += [_signature_html(s) for s in r.signatures]
    return "".join(out) + "</section>"


def to_html(reports: list[FileReport]) -> bytes:
    """Relatório para conferir e imprimir (ou salvar como PDF) pelo navegador."""
    version = html.escape(os.environ.get("VALIDA_VERSION") or "não informada")
    csp = f"default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-{_SCRIPT_HASH}'"
    return (
        '<!doctype html><html lang="pt-BR"><head><meta charset="utf-8">'
        f'<meta http-equiv="Content-Security-Policy" content="{csp}">'
        f"<title>Relatório de conformidade</title><style>{_STYLE}</style></head><body>"
        "<header><h1>Relatório de conformidade</h1>valida-sign · validação de assinaturas</header>"
        '<button id="print">Imprimir / Salvar como PDF</button>'
        + "".join(_document_html(r, n, len(reports)) for n, r in enumerate(reports, 1))
        + f"<footer>Versão do valida-sign: {version}. Relatório informativo, sem assinatura digital: "
          "confira o SHA-256 para saber se o documento é o mesmo que foi validado. Não substitui "
          "o verificador oficial (validar.iti.gov.br).</footer>"
        f"<script>{_SCRIPT}</script></body></html>").encode("utf-8")
