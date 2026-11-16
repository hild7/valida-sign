import hashlib
from pathlib import Path

from asn1crypto import x509 as a_x509
from pyhanko.pdf_utils.crypt import AuthStatus
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign.general import find_cms_attribute_iter
from pyhanko.sign.validation import validate_pdf_signature
from pyhanko_certvalidator import ValidationContext
from pyhanko_certvalidator.errors import PathError, ValidationError

from app.classify import classify_kind, load_icp_roots
from app.models import SignatureKind, SignatureResult, SignatureStatus
from app.safe_fetch import GuardedFetcherBackend

WARN_NO_TIMESTAMP = "Sem carimbo do tempo: validada na data atual"
WARN_NON_ICP = "Cadeia fora da ICP-Brasil: identidade não verificada pela ICP"
WARN_REVOCATION = "Revogação não verificada: LCR/OCSP inacessível ou bloqueada"


class PdfUnreadable(Exception):
    """PDF criptografado, corrompido ou que não é PDF."""


def _load_roots(directory: Path) -> list[a_x509.Certificate]:
    certs = []
    for path in sorted(Path(directory).glob("*")):
        if path.suffix.lower() not in (".crt", ".pem", ".cer"):
            continue
        data = path.read_bytes()
        try:
            if b"-----BEGIN" in data:
                from asn1crypto import pem
                _, _, data = pem.unarmor(data)
            certs.append(a_x509.Certificate.load(data))
        except ValueError:
            continue
    return certs


def _fingerprint(cert: a_x509.Certificate) -> str:
    return hashlib.sha256(cert.dump()).hexdigest()


def _timestamp_moment(sig):
    """Hora do carimbo do tempo embutido na assinatura (ou None)."""
    try:
        signer_info = sig.signed_data["signer_infos"][0]
        attrs = next(iter(find_cms_attribute_iter(signer_info["unsigned_attrs"], "signature_time_stamp_token")))
        token = attrs["content"]
        info = token["encap_content_info"]["content"].parsed
        return info["gen_time"].native
    except Exception:
        return None


def _ctx(roots, revocation_mode: str, timeout: int, moment=None) -> ValidationContext:
    return ValidationContext(
        trust_roots=roots, allow_fetching=True, revocation_mode=revocation_mode,
        moment=moment, fetcher_backend=GuardedFetcherBackend(timeout))


def _validate(sig, roots, revocation_mode, timeout):
    # com carimbo do tempo, a cadeia é validada no momento da assinatura
    moment = _timestamp_moment(sig)
    return validate_pdf_signature(sig, _ctx(roots, revocation_mode, timeout, moment))


def _result(sig, status_obj, **kw) -> SignatureResult:
    signed_at = status_obj.signer_reported_dt
    cert = status_obj.signing_cert
    return SignatureResult(
        field_name=str(sig.field_name),  # str puro: o objeto PDF referencia o arquivo aberto
        signer=str(cert.subject.native.get("common_name") or cert.subject.human_friendly),
        signed_at=signed_at.isoformat() if signed_at else None,
        **kw)


def _validate_one(sig, roots, icp_fps, mode, timeout) -> SignatureResult:
    soft = _validate(sig, roots, "soft-fail", timeout)
    if not soft.intact:
        return _result(sig, soft, status=SignatureStatus.INVALIDA,
                       reason="Documento alterado após a assinatura")
    if not soft.valid:
        return _result(sig, soft, status=SignatureStatus.INVALIDA,
                       reason="Assinatura criptograficamente inválida")
    if soft.revoked:
        return _result(sig, soft, status=SignatureStatus.INVALIDA,
                       reason="Certificado revogado")

    no_ts = soft.timestamp_validity is None
    if not soft.trusted:
        warning = WARN_NON_ICP
        if no_ts:
            warning += ". " + WARN_NO_TIMESTAMP + " (certificado pode estar expirado)"
        return _result(sig, soft, status=SignatureStatus.VALIDA,
                       kind=SignatureKind.AVANCADA, warning=warning)

    kind = classify_kind(_fingerprint(soft.validation_path.first), icp_fps)
    try:  # confirma a revogação em modo estrito
        confirmed = _validate(sig, roots, "require", timeout).trusted
    except (ValidationError, PathError):
        confirmed = False
    if confirmed:
        return _result(sig, soft, status=SignatureStatus.VALIDA, kind=kind,
                       warning=WARN_NO_TIMESTAMP if no_ts else None)
    if mode == "require":
        return _result(sig, soft, status=SignatureStatus.INVALIDA, kind=kind,
                       reason="Revogação do certificado não pôde ser verificada")
    return _result(sig, soft, status=SignatureStatus.VALIDA_REVOGACAO_NAO_VERIFICADA,
                   kind=kind, warning=WARN_REVOCATION)


def validate_signatures(pdf_path: Path, icp_roots_dir: Path, revocation_mode: str = "soft-fail",
                        fetch_timeout_s: int = 10) -> list[SignatureResult]:
    roots = _load_roots(icp_roots_dir)
    icp_fps = load_icp_roots(icp_roots_dir)
    try:
        with open(pdf_path, "rb") as fh:
            reader = PdfFileReader(fh)
            if reader.encrypted:
                if reader.decrypt(b"").status == AuthStatus.FAILED:
                    raise PdfUnreadable("PDF protegido por senha")
            sigs = list(reader.embedded_signatures)
            return [_validate_one(s, roots, icp_fps, revocation_mode, fetch_timeout_s)
                    for s in sigs]
    except PdfUnreadable:
        raise
    except Exception as e:  # PdfReadError, ValueError, etc.
        raise PdfUnreadable(f"PDF ilegível: {e}") from e
