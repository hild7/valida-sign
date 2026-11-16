import os
import signal
import subprocess
import sys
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


def _kill_tree(proc) -> None:
    """Encerra o veraPDF e a JVM filha (o script do veraPDF inicia o java como processo filho)."""
    try:
        if sys.platform == "win32":
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                           capture_output=True, timeout=10)
        else:
            os.killpg(proc.pid, signal.SIGKILL)
    except Exception:
        pass
    try:
        proc.kill()
    except Exception:
        pass


def check_pdfa(pdf_path: Path, verapdf_bin: str = "verapdf") -> PdfaResult:
    extra = ({"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if sys.platform == "win32"
             else {"start_new_session": True})
    try:
        proc = subprocess.Popen(
            [verapdf_bin, "--format", "xml", "--flavour", "0", str(pdf_path)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            encoding="utf-8", errors="replace", **extra)
    except FileNotFoundError:
        return PdfaResult(False, error="veraPDF não encontrado no servidor")
    except OSError:
        return PdfaResult(False, error="veraPDF não pôde ser executado no servidor")
    try:
        stdout, _ = proc.communicate(timeout=TIMEOUT_S)
    except subprocess.TimeoutExpired:
        _kill_tree(proc)
        try:
            proc.communicate(timeout=5)
        except Exception:
            pass
        return PdfaResult(False, error="veraPDF excedeu o tempo limite")
    return parse_verapdf_xml(stdout)
