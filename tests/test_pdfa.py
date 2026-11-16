import shutil

import pytest

from app.pdfa import check_pdfa, parse_verapdf_xml

COMPLIANT = (
    '<report><jobs><job><validationReport profileName="PDF/A-2B validation profile" '
    'statement="PDF file is compliant" isCompliant="true"/></job></jobs></report>'
)
NON_COMPLIANT = COMPLIANT.replace('isCompliant="true"', 'isCompliant="false"')
NO_REPORT = (
    '<report><jobs><job><taskResult type="PARSE" isSuccess="false"/></job></jobs></report>'
)


def test_parse_compliant_reports_part():
    r = parse_verapdf_xml(COMPLIANT)
    assert r.is_pdfa is True
    assert r.part == "PDF/A-2B"
    assert r.error is None


def test_parse_non_compliant():
    r = parse_verapdf_xml(NON_COMPLIANT)
    assert r.is_pdfa is False
    assert r.part is None


def test_parse_missing_validation_report_is_error():
    r = parse_verapdf_xml(NO_REPORT)
    assert r.is_pdfa is False
    assert "veraPDF" in r.error


def test_parse_garbage_is_error():
    assert "veraPDF" in parse_verapdf_xml("não é xml").error


def test_missing_verapdf_binary_gives_error(unsigned_pdf):
    r = check_pdfa(unsigned_pdf, verapdf_bin="verapdf-inexistente-xyz")
    assert r.is_pdfa is False
    assert "veraPDF" in r.error


@pytest.mark.skipif(shutil.which("verapdf") is None, reason="veraPDF não instalado")
def test_plain_pdf_is_not_pdfa(unsigned_pdf):
    r = check_pdfa(unsigned_pdf)
    assert r.is_pdfa is False
