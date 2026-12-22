"""Local X.509 PKI and PDF PAdES signing/verification via pyHanko (offline-first, SG-10)."""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from pydantic import BaseModel
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign import fields, signers, timestamps
from pyhanko.sign.fields import SigSeedSubFilter
from pyhanko.sign.validation import validate_pdf_signature
from pyhanko_certvalidator import ValidationContext
from pyhanko_certvalidator.registry import SimpleCertificateStore

from seralis.core.clock import utc_now
from seralis.domain import compute_sha256


class SigningIdentityInfo(BaseModel):
    key_pem_path: str
    cert_pem_path: str
    cert_sha256: str
    subject: str
    sig_alg: str = "ecdsa-p384-sha384-pades"
    schema_version: str = "1.0"


class PadesSignatureInfo(BaseModel):
    output_pdf: str
    pdf_sha256: str
    sig_alg: str = "ecdsa-p384-sha384-pades"
    schema_version: str = "1.0"
    timestamped: bool = False


class PadesVerificationResult(BaseModel):
    ok: bool
    intact: bool
    valid: bool
    trusted: bool
    signatures_found: int
    pdf_sha256: str
    signer_subject: str | None = None
    message: str


def generate_local_signing_identity(
    out_dir: Path,
    *,
    common_name: str = "Seralis Local Audit Signer",
    organization: str = "Seralis Advisory",
    validity_days: int = 365,
) -> SigningIdentityInfo:
    """Generate a self-signed ECDSA P-384 local X.509 keypair for offline PAdES signing."""
    out_dir.mkdir(parents=True, exist_ok=True)
    private_key = ec.generate_private_key(ec.SECP384R1())

    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, organization),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ]
    )
    now = utc_now()
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=validity_days))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=True,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(private_key, hashes.SHA384())
    )

    key_pem = out_dir / "seralis_signer.key.pem"
    cert_pem = out_dir / "seralis_signer.cert.pem"

    key_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    cert_bytes = cert.public_bytes(serialization.Encoding.PEM)

    key_pem.write_bytes(key_bytes)
    cert_pem.write_bytes(cert_bytes)

    return SigningIdentityInfo(
        key_pem_path=str(key_pem),
        cert_pem_path=str(cert_pem),
        cert_sha256=compute_sha256(cert_bytes),
        subject=subject.rfc4514_string(),
    )


def sign_pdf_pades(
    input_pdf: Path,
    output_pdf: Path,
    *,
    key_pem: Path,
    cert_pem: Path,
    reason: str = "Seralis Offline Security & PQC Audit Integrity Signature",
    location: str = "Local workstation",
    tsa_url: str | None = None,
) -> PadesSignatureInfo:
    """Sign a PDF using PAdES-B (offline by default; optional RFC 3161 TSA if explicitly set)."""
    signer = signers.SimpleSigner.load(  # type: ignore[no-untyped-call]
        key_file=str(key_pem),
        cert_file=str(cert_pem),
        ca_chain_files=(str(cert_pem),),
    )
    if signer is None:
        raise RuntimeError(f"Failed to load PAdES signing identity from {key_pem} / {cert_pem}.")

    timestamper = timestamps.HTTPTimeStamper(tsa_url) if tsa_url else None
    meta = signers.PdfSignatureMetadata(
        field_name="SeralisPAdES",
        reason=reason,
        location=location,
        md_algorithm="sha384",
        subfilter=SigSeedSubFilter.PADES,
    )

    output_pdf.parent.mkdir(parents=True, exist_ok=True)
    with input_pdf.open("rb") as inf:
        writer = IncrementalPdfFileWriter(inf, strict=False)
        fields.append_signature_field(writer, fields.SigFieldSpec(sig_field_name="SeralisPAdES"))
        pdf_signer = signers.PdfSigner(meta, signer=signer, timestamper=timestamper)
        with output_pdf.open("wb") as outf:
            pdf_signer.sign_pdf(writer, output=outf)

    return PadesSignatureInfo(
        output_pdf=str(output_pdf),
        pdf_sha256=compute_sha256(output_pdf.read_bytes()),
        timestamped=tsa_url is not None,
    )


def verify_pdf_pades(
    pdf_path: Path,
    *,
    trusted_cert_pem: Path | None = None,
) -> PadesVerificationResult:
    """Verify cryptographic PAdES integrity of a PDF offline (detects any 1-byte tamper)."""
    raw_bytes = pdf_path.read_bytes()
    pdf_digest = compute_sha256(raw_bytes)

    trust_roots: list[object] = []
    if trusted_cert_pem is not None:
        from asn1crypto import pem as asn1_pem  # type: ignore[import-untyped]
        from asn1crypto import x509 as asn1_x509

        pem_bytes = trusted_cert_pem.read_bytes()
        if asn1_pem.detect(pem_bytes):
            _, _, der_bytes = asn1_pem.unarmor(pem_bytes)
        else:
            der_bytes = pem_bytes
        trust_roots.append(asn1_x509.Certificate.load(der_bytes))

    try:
        with pdf_path.open("rb") as fh:
            reader = PdfFileReader(fh, strict=False)
            sigs = reader.embedded_signatures
            if not sigs:
                return PadesVerificationResult(
                    ok=False,
                    intact=False,
                    valid=False,
                    trusted=False,
                    signatures_found=0,
                    pdf_sha256=pdf_digest,
                    message="No PAdES digital signature embedded in PDF.",
                )
            sig = sigs[-1]
            # If no external trust root is passed, load the embedded signer cert as trust root
            # for pure cryptographic integrity verification while reporting trusted=False.
            roots = trust_roots if trust_roots else [sig.signer_cert]
            vc = ValidationContext(
                trust_roots=roots,
                other_certs=[],
                allow_fetching=False,
                revocation_mode="soft-fail",
            )
            if isinstance(vc.certificate_registry, SimpleCertificateStore):
                pass
            status = validate_pdf_signature(sig, vc)
            intact = bool(status.intact)
            valid = bool(status.valid)
            trusted = bool(status.trusted) if trust_roots else False
            subject = sig.signer_cert.subject.human_friendly if sig.signer_cert else None
            ok = intact and valid and (trusted if trust_roots else True)
            msg = (
                f"PAdES signature valid (intact={intact}, trusted_root={trusted}, "
                f"signer='{subject}')."
                if ok
                else f"PAdES verification FAILED (intact={intact}, valid={valid}, "
                f"trusted_root={trusted})."
            )
            return PadesVerificationResult(
                ok=ok,
                intact=intact,
                valid=valid,
                trusted=trusted,
                signatures_found=len(sigs),
                pdf_sha256=pdf_digest,
                signer_subject=subject,
                message=msg,
            )
    except Exception as exc:
        return PadesVerificationResult(
            ok=False,
            intact=False,
            valid=False,
            trusted=False,
            signatures_found=0,
            pdf_sha256=pdf_digest,
            message=f"PAdES verification error (corrupted or tampered PDF): {exc}",
        )
