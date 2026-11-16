import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path

from app.models import PdfaResult

TIMEOUT_S = 60


def parse_verapdf_xml(xml_text: str) -> PdfaResult:
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return PdfaResult(False, error="Saída do veraPDF não pôde ser interpretada")
    report = root.find(".//validationReport")
    if report is None:
        return PdfaResult(False, error="veraPDF não conseguiu analisar o arquivo")
    if report.get("isCompliant") == "true":
        profile = report.get("profileName", "")
        part = profile.replace(" validation profile", "").strip() or None
        return PdfaResult(True, part=part)
    return PdfaResult(False)


def check_pdfa(pdf_path: Path, verapdf_bin: str = "verapdf") -> PdfaResult:
    try:
        proc = subprocess.run(
            [verapdf_bin, "--format", "xml", "--flavour", "0", str(pdf_path)],
            capture_output=True, text=True, timeout=TIMEOUT_S)
    except FileNotFoundError:
        return PdfaResult(False, error="veraPDF não encontrado no servidor")
    except OSError:
        return PdfaResult(False, error="veraPDF não pôde ser executado no servidor")
    except subprocess.TimeoutExpired:
        return PdfaResult(False, error="veraPDF excedeu o tempo limite")
    return parse_verapdf_xml(proc.stdout)
