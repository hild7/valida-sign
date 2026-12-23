"""Helpers que geram PDFs de teste (assinados ou não) com certs sintéticos."""
import datetime
import io

from asn1crypto import keys as a_keys, x509 as a_x509
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from pyhanko.pdf_utils import generic
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.pdf_utils.writer import PdfFileWriter
from pyhanko.sign import signers
from pyhanko.sign.timestamps import DummyTimeStamper
from pyhanko_certvalidator.registry import SimpleCertificateStore

NOW = datetime.datetime.now(datetime.timezone.utc)


def base_pdf(encrypt_with: str | None = None) -> bytes:
    w = PdfFileWriter()
    page = generic.DictionaryObject({
        generic.pdf_name("/Type"): generic.pdf_name("/Page"),
        generic.pdf_name("/MediaBox"): generic.ArrayObject(
            [generic.NumberObject(n) for n in (0, 0, 200, 200)]),
        generic.pdf_name("/Resources"): generic.DictionaryObject(),
    })
    w.insert_page(page)
    if encrypt_with:
        w.encrypt(owner_pass=encrypt_with, user_pass=encrypt_with)
    out = io.BytesIO()
    w.write(out)
    return out.getvalue()


class Cert:
    def __init__(self, cn, issuer: "Cert | None" = None, not_before=None,
                 days_valid=365, crl_url=None, timestamping=False, use_rsa=False, ca=False, non_repudiation=True,
                 digital_signature=True, key_encipherment=False):
        self.issuer = issuer
        self.key = (rsa.generate_private_key(65537, 2048) if use_rsa
                    else ec.generate_private_key(ec.SECP256R1()))
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
        nb = not_before or NOW - datetime.timedelta(days=1)
        signer_key = issuer.key if issuer else self.key
        issuer_name = issuer.cert.subject if issuer else name
        is_ca = issuer is None or ca
        b = (x509.CertificateBuilder().subject_name(name).issuer_name(issuer_name)
             .public_key(self.key.public_key()).serial_number(x509.random_serial_number())
             .not_valid_before(nb).not_valid_after(nb + datetime.timedelta(days=days_valid))
             .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
             .add_extension(x509.KeyUsage(digital_signature, non_repudiation or (is_ca and digital_signature), key_encipherment, False, False, is_ca, is_ca,
                                          False, False), critical=True))
        if timestamping:
            b = b.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.TIME_STAMPING]),
                                critical=True)
        if crl_url:
            b = b.add_extension(x509.CRLDistributionPoints([x509.DistributionPoint(
                [x509.UniformResourceIdentifier(crl_url)], None, None, None)]), critical=False)
        self.cert = b.sign(signer_key, hashes.SHA256())

    @property
    def pem(self) -> bytes:
        return self.cert.public_bytes(serialization.Encoding.PEM)

    def _asn1(self):
        return a_x509.Certificate.load(self.cert.public_bytes(serialization.Encoding.DER))

    def _asn1_key(self):
        der = self.key.private_bytes(serialization.Encoding.DER,
                                     serialization.PrivateFormat.PKCS8,
                                     serialization.NoEncryption())
        return a_keys.PrivateKeyInfo.load(der)

    def _registry(self, embed_issuer=True):
        reg = SimpleCertificateStore()
        if self.issuer and embed_issuer:
            reg.register(self.issuer._asn1())
        return reg

    def signer(self, embed_issuer=True):
        return signers.SimpleSigner(signing_cert=self._asn1(), signing_key=self._asn1_key(),
                                    cert_registry=self._registry(embed_issuer))

    def timestamper(self, fixed_dt):
        return DummyTimeStamper(tsa_cert=self._asn1(), tsa_key=self._asn1_key(),
                                certs_to_embed=self._registry(), fixed_dt=fixed_dt)


def sign(pdf: bytes, cert: Cert, field_name="Sig1", timestamper=None, embed_issuer=True,
         strict=True) -> bytes:
    w = IncrementalPdfFileWriter(io.BytesIO(pdf), strict=strict)
    out = signers.sign_pdf(
        w, signers.PdfSignatureMetadata(field_name=field_name),
        signer=cert.signer(embed_issuer), timestamper=timestamper)
    return out.getvalue()


def incremental_modify(pdf: bytes) -> bytes:
    """Altera a página num update incremental DEPOIS da assinatura (fora do intervalo assinado)."""
    w = IncrementalPdfFileWriter(io.BytesIO(pdf))
    page = w.root["/Pages"]["/Kids"][0].get_object()
    page["/Rotate"] = generic.NumberObject(90)
    w.update_container(page)
    out = io.BytesIO()
    w.write(out)
    return out.getvalue()


def add_doc_timestamp(pdf: bytes, tsa: Cert, dt) -> bytes:
    w = IncrementalPdfFileWriter(io.BytesIO(pdf))
    out = signers.PdfTimeStamper(tsa.timestamper(dt)).timestamp_pdf(w, "sha256")
    return out.getvalue()


def hybrid_base_pdf() -> bytes:
    """PDF de referência híbrida (tabela xref + /XRefStm), como o que o Microsoft Word exporta."""
    out = bytearray(b"%PDF-1.7\n")
    offsets = []

    def obj(body: bytes):
        offsets.append(len(out))
        out.extend(b"%d 0 obj\n%s\nendobj\n" % (len(offsets), body))

    obj(b"<< /Type /Catalog /Pages 2 0 R >>")
    obj(b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>")
    obj(b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Resources << >> >>")
    entry = b"\x01" + len(out).to_bytes(4, "big") + b"\x00\x00"
    obj(b"<< /Type /XRef /Size 5 /Index [4 1] /W [1 4 2] /Root 1 0 R /Length 7 >>\n"
        b"stream\n" + entry + b"\nendstream")
    table = len(out)
    out.extend(b"xref\n0 5\n0000000000 65535 f \n")
    for off in offsets:
        out.extend(b"%010d 00000 n \n" % off)
    out.extend(b"trailer\n<< /Size 5 /Root 1 0 R /XRefStm %d >>\nstartxref\n%d\n%%%%EOF\n"
               % (offsets[3], table))
    return bytes(out)
