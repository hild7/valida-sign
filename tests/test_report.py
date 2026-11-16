import io

import openpyxl

from app.models import FileReport, PdfaResult, SignatureKind, SignatureResult, SignatureStatus
from app.report import COLUMNS, report_rows, to_csv, to_xlsx


def sig(name="S1", **kw):
    d = dict(field_name=name, signer="Fulano", status=SignatureStatus.VALIDA,
             kind=SignatureKind.QUALIFICADA, signed_at="2026-01-01T10:00:00+00:00")
    d.update(kw)
    return SignatureResult(**d)


def test_unsigned_file_has_single_row_sem_assinatura():
    rows = report_rows([FileReport("a.pdf", [], PdfaResult(True, "PDF/A-2B"))])
    assert len(rows) == 1
    assert rows[0]["Situação"] == "Sem assinatura"
    assert rows[0]["PDF/A"] == "PDF/A-2B"


def test_two_signatures_two_rows_same_filename():
    rows = report_rows([FileReport("a.pdf", [sig("S1"), sig("S2")], PdfaResult(False))])
    assert [r["Arquivo"] for r in rows] == ["a.pdf", "a.pdf"]
    assert [r["Assinatura"] for r in rows] == ["S1", "S2"]
    assert rows[0]["PDF/A"] == "Não"
    assert rows[0]["Tipo"] == "Qualificada"


def test_invalid_and_warning_columns():
    s = sig(status=SignatureStatus.INVALIDA, kind=None, reason="Documento alterado",
            warning="aviso x")
    [r] = report_rows([FileReport("a.pdf", [s], PdfaResult(False))])
    assert r["Situação"] == "Inválida"
    assert r["Motivo"] == "Documento alterado"
    assert r["Aviso"] == "aviso x"
    assert r["Tipo"] == ""


def test_error_file_row_has_erro_column():
    [r] = report_rows([FileReport("x.pdf", error="PDF protegido por senha")])
    assert r["Erro"] == "PDF protegido por senha"
    assert r["Situação"] == ""


def test_pdfa_error_goes_to_erro_column():
    [r] = report_rows([FileReport("a.pdf", [], PdfaResult(False, error="veraPDF não encontrado"))])
    assert "veraPDF" in r["Erro"]


def test_formula_injection_filename_is_neutralized():
    rows = report_rows([FileReport('=HYPERLINK("http://x")', [], PdfaResult(False))])
    assert rows[0]["Arquivo"].startswith("'=")
    for prefix in ("+cmd", "-cmd", "@cmd"):
        [r] = report_rows([FileReport(prefix, [], PdfaResult(False))])
        assert r["Arquivo"] == "'" + prefix


def test_xlsx_roundtrip_with_openpyxl():
    data = to_xlsx([FileReport("a.pdf", [sig()], PdfaResult(True, "PDF/A-1B"))])
    ws = openpyxl.load_workbook(io.BytesIO(data)).active
    assert [c.value for c in ws[1]] == COLUMNS
    assert ws.cell(2, 1).value == "a.pdf"


def test_csv_has_bom_and_semicolon():
    data = to_csv([FileReport("á.pdf", [sig()], PdfaResult(True, "PDF/A-1B"))])
    assert data.startswith(b"\xef\xbb\xbf")
    first = data.decode("utf-8-sig").splitlines()[0]
    assert first == ";".join(COLUMNS)
    assert "á.pdf" in data.decode("utf-8-sig")


def test_modified_after_signing_status_label():
    s = sig(status=SignatureStatus.VALIDA_COM_ALTERACOES_POSTERIORES, kind=SignatureKind.AVANCADA)
    [r] = report_rows([FileReport("a.pdf", [s], PdfaResult(False))])
    assert r["Situação"] == "Válida (arquivo alterado após a assinatura)"
