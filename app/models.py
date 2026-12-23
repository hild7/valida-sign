from dataclasses import dataclass, field
from enum import Enum


class SignatureStatus(str, Enum):
    VALIDA = "VALIDA"
    INVALIDA = "INVALIDA"
    INDETERMINADA = "INDETERMINADA"
    VALIDA_REVOGACAO_NAO_VERIFICADA = "VALIDA_REVOGACAO_NAO_VERIFICADA"
    VALIDA_COM_ALTERACOES_POSTERIORES = "VALIDA_COM_ALTERACOES_POSTERIORES"


class SignatureKind(str, Enum):
    QUALIFICADA = "QUALIFICADA"
    AVANCADA = "AVANCADA"


@dataclass
class SignatureResult:
    field_name: str
    signer: str
    status: SignatureStatus
    kind: SignatureKind | None = None
    reason: str | None = None
    warning: str | None = None
    signed_at: str | None = None
    # dados para auditoria (relatório HTML)
    time_source: str | None = None
    cpf: str | None = None  # sempre mascarado
    cert_serial: str | None = None
    cert_issuer: str | None = None
    cert_valid_from: str | None = None
    cert_valid_to: str | None = None
    chain: list[str] | None = None  # do assinante até a raiz


@dataclass
class PdfaResult:
    is_pdfa: bool
    part: str | None = None
    error: str | None = None


@dataclass
class FileReport:
    filename: str
    signatures: list[SignatureResult] = field(default_factory=list)
    pdfa: PdfaResult | None = None
    error: str | None = None
    sha256: str | None = None
    size: int | None = None
    validated_at: str | None = None
