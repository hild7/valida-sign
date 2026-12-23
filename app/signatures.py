import hashlib
import logging
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

from asn1crypto import x509 as a_x509
from cryptography.hazmat.primitives import serialization
from pyhanko.pdf_utils.crypt import AuthStatus
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign.diff_analysis import ModificationLevel
from pyhanko.sign.general import find_cms_attribute_iter
from pyhanko.sign.validation import KeyUsageConstraints, validate_pdf_signature
from pyhanko_certvalidator import ValidationContext
from pyhanko_certvalidator.policy_decl import DEFAULT_WEAK_HASH_ALGOS, DisallowWeakAlgorithmsPolicy
from pyhanko_certvalidator.errors import (
    InvalidCertificateError, PathError, RevokedError, ValidationError)

from app import asn1_compat  # noqa: F401  (ajusta o asn1crypto ao ser importado)
from app.classify import classify_kind, dir_signature, load_certs, load_icp_roots
from app.models import SignatureKind, SignatureResult, SignatureStatus
from app.safe_fetch import GuardedFetcherBackend, retry_failures

WARN_NO_TIMESTAMP = "Sem carimbo do tempo: validada na data atual"
WARN_TS_UNTRUSTED = "Carimbo do tempo não confiável: ignorado, validada na data atual"
WARN_NON_ICP = "Cadeia fora da ICP-Brasil: identidade não verificada pela ICP"
WARN_MODIFIED = ("O arquivo foi alterado após esta assinatura. A assinatura em si está íntegra, "
                 "mas a análise automática não conseguiu classificar as alterações como "
                 "inofensivas (podem ser assinaturas posteriores de outra ferramenta); confira "
                 "no validar.iti.gov.br")
WARN_REVOCATION = "Revogação não verificada: LCR/OCSP inacessível ou bloqueada"
WARN_HYBRID = ("PDF de referência híbrida (comum em arquivos exportados pelo Word): a detecção de "
               "alterações posteriores é menos confiável neste formato")

# trust_problem_indic de "não chega a nenhuma raiz confiável" (cadeia fora da ICP-Brasil)
_NO_TRUST_ANCHOR = {"NO_CERTIFICATE_CHAIN_FOUND", "CHAIN_CONSTRAINTS_FAILURE"}
_EXPIRED = {"OUT_OF_BOUNDS_NO_POE", "OUT_OF_BOUNDS_NOT_REVOKED", "EXPIRED"}


logger = logging.getLogger("valida_sign")


class PdfUnreadable(Exception):
    """PDF criptografado, corrompido ou que não é PDF."""


_TRUST_CACHE: dict = {}
_TRUST_LOCK = threading.Lock()


def load_trust_material(directory: Path | None) -> tuple[list, list]:
    """(raízes, intermediárias) de um diretório: só certificados autoassinados são âncoras.
    Resultado em cache, invalidado quando o conteúdo do diretório muda."""
    if directory is None or not Path(directory).is_dir():
        return [], []
    key = (str(directory), dir_signature(directory))
    with _TRUST_LOCK:
        cached = _TRUST_CACHE.get(key)
        if cached is None:
            roots, helpers = [], []
            for path in sorted(Path(directory).glob("*")):
                if path.suffix.lower() not in (".crt", ".pem", ".cer"):
                    continue
                for c in load_certs(path.read_bytes()):
                    cert = a_x509.Certificate.load(c.public_bytes(serialization.Encoding.DER))
                    (roots if c.subject == c.issuer else helpers).append(cert)
            for old in [k for k in _TRUST_CACHE if k[0] == key[0]]:
                del _TRUST_CACHE[old]
            cached = _TRUST_CACHE[key] = (roots, helpers)
        return list(cached[0]), list(cached[1])


def _fingerprint(cert: a_x509.Certificate) -> str:
    return hashlib.sha256(cert.dump()).hexdigest()


def _timestamp_moment(sig):
    """Hora do carimbo do tempo embutido na assinatura (ou None)."""
    try:
        signer_info = sig.signed_data["signer_infos"][0]
        attrs = next(iter(find_cms_attribute_iter(
            signer_info["unsigned_attrs"], "signature_time_stamp_token")))
        token = attrs["content"]
        info = token["encap_content_info"]["content"].parsed
        return info["gen_time"].native
    except Exception:
        return None


# A política do pyHanko aceita SHA-1 apenas para que a validação chegue ao fim e possamos
# reportar o motivo exato; a assinatura com SHA-1 é então marcada INVALIDA em _validate_core
# (o validador do ITI a reprova). MD2/MD5 continuam proibidos pela própria política.
_POLICY = DisallowWeakAlgorithmsPolicy(
    weak_hash_algos=frozenset(DEFAULT_WEAK_HASH_ALGOS) - {"sha1"})


# Certificados gov.br de assinatura avançada só trazem digitalSignature (sem nonRepudiation);
# o validador do ITI os aprova, então aceitamos qualquer um dos dois usos.
_KEY_USAGE = KeyUsageConstraints(
    key_usage={"non_repudiation", "digital_signature"}, match_all_key_usages=False)


def _run(sig, trust, revocation_mode, timeout, moment=None):
    """Valida no momento dado; em momento passado aceita LCR emitida depois dele."""
    ctx = ValidationContext(
        trust_roots=trust[0], other_certs=trust[1], allow_fetching=True,
        revocation_mode=revocation_mode,
        moment=moment, retroactive_revinfo=moment is not None,
        algorithm_usage_policy=_POLICY,
        fetcher_backend=GuardedFetcherBackend(timeout))
    token = retry_failures.set(revocation_mode == "require")
    try:
        return validate_pdf_signature(sig, ctx, key_usage_settings=_KEY_USAGE)
    finally:
        retry_failures.reset(token)


def _signer_name(sig) -> str:
    try:
        cert = sig.signer_cert
        return str(cert.subject.native.get("common_name") or cert.subject.human_friendly)
    except Exception:
        return "(assinante não identificado)"


_CPF_OID = "2.16.76.1.3.1"  # ICP-Brasil/gov.br: nascimento (8) + CPF (11) + outros dados


def _masked_cpf(cert) -> str | None:
    for name in cert.subject_alt_name_value or []:
        if name.name == "other_name" and name.chosen["type_id"].dotted == _CPF_OID:
            value = name.chosen["value"].parsed.native
            text = value.decode("latin-1") if isinstance(value, bytes) else str(value)
            cpf = text[8:19]
            if len(cpf) == 11 and cpf.isdigit():
                return f"***.{cpf[3:6]}.{cpf[6:9]}-**"
    return None


def _cert_details(sig) -> dict:
    """Dados do certificado para auditoria; um campo ilegível não impede o resultado."""
    details = {}
    readers = {
        "cpf": _masked_cpf,
        "cert_serial": lambda c: format(c.serial_number, "X"),
        "cert_issuer": lambda c: str(c.issuer.native.get("common_name") or c.issuer.human_friendly),
        "cert_valid_from": lambda c: c["tbs_certificate"]["validity"]["not_before"].native.isoformat(),
        "cert_valid_to": lambda c: c["tbs_certificate"]["validity"]["not_after"].native.isoformat(),
    }
    for field, read in readers.items():
        try:
            details[field] = read(sig.signer_cert)
        except Exception:
            details[field] = None
    return details


def _chain_names(path) -> list[str]:
    certs = list(path.iter_certs(include_root=True))
    return [str(c.subject.native.get("common_name") or c.subject.human_friendly)
            for c in reversed(certs)]


def _result(sig, signed_at=None, **kw) -> SignatureResult:
    time_source = "carimbo do tempo" if signed_at is not None else None
    if signed_at is None:
        try:
            signed_at = sig.self_reported_timestamp
        except Exception:
            signed_at = None
        time_source = "declarada pelo signatário" if signed_at else None
    return SignatureResult(
        field_name=str(sig.field_name),  # str puro: o objeto PDF referencia o arquivo aberto
        signer=_signer_name(sig),
        signed_at=signed_at.isoformat() if signed_at else None,
        time_source=time_source,
        **_cert_details(sig),
        **kw)


def _join(*warnings: str | None) -> str | None:
    parts = [w for w in warnings if w]
    return ". ".join(parts) if parts else None


def _validate_one(sig, roots, icp_fps, mode, timeout) -> SignatureResult:
    flags = {"modified": False}
    result = _validate_core(sig, roots, icp_fps, mode, timeout, flags)
    modified = flags["modified"]
    if modified and result.status != SignatureStatus.INVALIDA:
        result.warning = _join(result.warning, WARN_MODIFIED)
        if result.status == SignatureStatus.VALIDA:
            result.status = SignatureStatus.VALIDA_COM_ALTERACOES_POSTERIORES
    return result


def _validate_core(sig, roots, icp_fps, mode, timeout, flags):
    # 1. Carimbo do tempo: só vale se for íntegro, válido e emitido por TSA confiável.
    moment, ts_warning = _timestamp_moment(sig), None
    st = None
    if moment is not None:
        st = _run(sig, roots, "soft-fail", timeout, moment)
        tv = st.timestamp_validity
        if not (tv and tv.intact and tv.valid and tv.trusted):
            moment, st, ts_warning = None, None, WARN_TS_UNTRUSTED
    if st is None:
        st = _run(sig, roots, "soft-fail", timeout)
    has_ts = moment is not None
    signed_at = moment if has_ts else None

    def res(status, **kw):
        return _result(sig, signed_at, status=status, **kw)

    # 2. Integridade e alterações posteriores.
    if not st.intact:
        return res(SignatureStatus.INVALIDA, reason="Documento alterado após a assinatura")
    if not st.valid:
        return res(SignatureStatus.INVALIDA, reason="Assinatura criptograficamente inválida")
    flags["modified"] = (st.modification_level == ModificationLevel.OTHER
                         or st.docmdp_ok is False)
    if st.md_algorithm == "sha1":
        return res(SignatureStatus.INVALIDA,
                   reason="Resumo criptográfico SHA-1 não é aceito (o validador do ITI reprova "
                          "assinaturas com SHA-1)")
    if st.revoked:
        return res(SignatureStatus.INVALIDA, reason="Certificado revogado")

    # 3. Cadeia de confiança.
    if not st.trusted:
        indic = getattr(st.trust_problem_indic, "name", str(st.trust_problem_indic))
        if indic in _NO_TRUST_ANCHOR:
            # O pyHanko dá o mesmo indicador para certificado autoassinado e para certificado
            # que não pode assinar (uso de chave); só o primeiro é "apenas fora da ICP".
            try:
                _KEY_USAGE.validate(sig.signer_cert)
            except InvalidCertificateError:
                return res(SignatureStatus.INVALIDA,
                           reason="O uso de chave do certificado não permite assinar documentos")
            return res(SignatureStatus.VALIDA, kind=SignatureKind.AVANCADA,
                       warning=_join(WARN_NON_ICP, None if has_ts else WARN_NO_TIMESTAMP,
                                     ts_warning))
        if indic in _EXPIRED:
            if has_ts:
                return res(SignatureStatus.INVALIDA, reason="Certificado expirado")
            return _expired_without_timestamp(sig, roots, icp_fps, timeout, res, ts_warning)
        return res(SignatureStatus.INVALIDA,
                   reason=f"Cadeia de certificação não pôde ser validada ({indic})")

    kind = classify_kind(_fingerprint(st.validation_path.first), icp_fps)
    chain = _chain_names(st.validation_path)

    def res_chain(status, **kw):
        return res(status, chain=chain, **kw)

    base_warning = _join(None if has_ts else WARN_NO_TIMESTAMP, ts_warning)

    # 4. Confirmação estrita da revogação (mesmo momento da validação).
    try:
        strict = _run(sig, roots, "require", timeout, moment)
        if strict.revoked:
            return res_chain(SignatureStatus.INVALIDA, kind=kind, reason="Certificado revogado")
        confirmed = strict.trusted
    except RevokedError:
        return res_chain(SignatureStatus.INVALIDA, kind=kind, reason="Certificado revogado")
    except (ValidationError, PathError):
        confirmed = False
    if confirmed:
        return res_chain(SignatureStatus.VALIDA, kind=kind, warning=base_warning)
    if mode == "require":
        return res_chain(SignatureStatus.INVALIDA, kind=kind,
                   reason="Revogação do certificado não pôde ser verificada")
    return res_chain(SignatureStatus.VALIDA_REVOGACAO_NAO_VERIFICADA, kind=kind,
               warning=_join(WARN_REVOCATION, base_warning))


def _expired_without_timestamp(sig, roots, icp_fps, timeout, res, ts_warning):
    """Certificado vencido e sem prova de quando assinou: INDETERMINADA, como no ITI. Só vale se,
    enquanto o certificado ainda valia, a cadeia fecha e não há revogação; senão é INVALIDA."""
    reason = ("Certificado expirado e sem carimbo do tempo confiável: não é possível comprovar a"
              " validade na data da assinatura")
    not_after = sig.signer_cert["tbs_certificate"]["validity"]["not_after"].native
    if not_after >= datetime.now(timezone.utc):  # não é o caso de certificado vencido
        return res(SignatureStatus.INVALIDA, reason=reason)
    try:
        then = _run(sig, roots, "soft-fail", timeout, not_after - timedelta(minutes=1))
    except RevokedError:
        return res(SignatureStatus.INVALIDA, reason="Certificado revogado")
    if then.revoked:
        return res(SignatureStatus.INVALIDA, reason="Certificado revogado")
    if not then.trusted:
        return res(SignatureStatus.INVALIDA, reason=reason)
    return res(SignatureStatus.INDETERMINADA,
               kind=classify_kind(_fingerprint(then.validation_path.first), icp_fps),
               chain=_chain_names(then.validation_path),
               reason=reason, warning=ts_warning)


def validate_signatures(pdf_path: Path, icp_roots_dir: Path, revocation_mode: str = "soft-fail",
                        fetch_timeout_s: int = 10,
                        other_roots_dir: Path | None = None) -> list[SignatureResult]:
    """Raízes ICP-Brasil => qualificada. Raízes de other_roots_dir (ex.: gov.br) são confiáveis
    para a cadeia, mas a assinatura continua avançada."""
    icp_roots, icp_helpers = load_trust_material(icp_roots_dir)
    other_roots, other_helpers = load_trust_material(other_roots_dir)
    roots = (icp_roots + other_roots, icp_helpers + other_helpers)
    icp_fps = load_icp_roots(icp_roots_dir)
    try:
        with open(pdf_path, "rb") as fh:
            reader = PdfFileReader(fh)
            if reader.encrypted:
                if reader.decrypt(b"").status == AuthStatus.FAILED:
                    raise PdfUnreadable("PDF protegido por senha")
            sigs = list(reader.embedded_regular_signatures)  # ignora DocTimeStamp
            hybrid = reader.xrefs.hybrid_xrefs_present
            results = []
            for s in sigs:
                try:
                    if hybrid:
                        # No modo estrito o pyHanko recusa o formato inteiro. Libera só essa
                        # trava (o leitor continua estrito) e avisa o usuário.
                        s._enforce_hybrid_xref_policy = lambda: None
                    result = _validate_one(s, roots, icp_fps, revocation_mode, fetch_timeout_s)
                    if hybrid and result.status != SignatureStatus.INVALIDA:
                        result.warning = _join(result.warning, WARN_HYBRID)
                    results.append(result)
                except Exception:  # uma assinatura ruim não descarta as demais
                    logger.exception("falha ao validar assinatura %s", s.field_name)
                    results.append(_result(
                        s, status=SignatureStatus.INVALIDA,
                        reason="Falha inesperada ao validar a assinatura"))
            return results
    except PdfUnreadable:
        raise
    except Exception as e:  # PdfReadError, ValueError, etc.
        logger.info("PDF ilegível: %s", e)
        raise PdfUnreadable("PDF ilegível ou corrompido") from e
