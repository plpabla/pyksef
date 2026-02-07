"""Utility for producing organization (seal) certificates accepted by KSeF.

The generated certificate follows the documented KSeF expectations for
organization seals:
* Required subject attributes (O=, 2.5.4.97, CN=, C=).
* Forbidden givenName/surname attributes are intentionally omitted.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
import argparse
from typing import Union

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

__all__ = ["create_cert_org", "CertificateArtifacts"]


@dataclass(slots=True)
class CertificateArtifacts:
    """Holds file locations plus the SHA-256 fingerprint."""

    certificate_path: Path
    private_key_path: Path
    pkcs12_path: Path | None
    fingerprint_sha256: str


def _normalize_nip(nip: Union[int, str]) -> str:
    """Return a validated 10 digit NIP string."""

    if isinstance(nip, int):
        digits = f"{nip:010d}"
    elif isinstance(nip, str):
        digits = "".join(ch for ch in nip if ch.isdigit())
    else:
        raise TypeError("NIP must be provided as an int or str")

    if len(digits) != 10 or not digits.isdigit():
        raise ValueError("NIP must contain exactly 10 digits")

    weights = [6, 5, 7, 2, 3, 4, 5, 6, 7]
    checksum = sum(w * int(d) for w, d in zip(weights, digits[:-1])) % 11
    if checksum == 10 or checksum != int(digits[-1]):
        raise ValueError("Provided NIP does not pass the checksum test")

    return digits


def _password_to_bytes(value: str | bytes) -> bytes:
    return value if isinstance(value, bytes) else value.encode("utf-8")


def create_cert_org(
    nip: Union[int, str],
    *,
    organization_name: str | None = None,
    common_name: str | None = None,
    country: str = "PL",
    output_dir: str | Path = "cert",
    validity_days: int = 365,
    key_size: int = 3072,
    pfx_password: str | bytes | None = None,
    pfx_name: str | None = None,
) -> CertificateArtifacts:
    """Create a self-signed organization certificate compliant with KSeF rules."""

    normalized_nip = _normalize_nip(nip)
    org_name = organization_name or f"Example Company {normalized_nip}"
    cn_value = common_name or f"KSeF Test Seal {normalized_nip}"
    organization_identifier = f"VATPL-{normalized_nip}"

    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)
    certificate_path = output_path / f"ksef-org-{normalized_nip}-cert.pem"
    private_key_path = output_path / f"ksef-org-{normalized_nip}-key.pem"

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    public_key = private_key.public_key()

    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, org_name),
            x509.NameAttribute(
                NameOID.ORGANIZATION_IDENTIFIER, organization_identifier
            ),
            x509.NameAttribute(NameOID.COMMON_NAME, cn_value),
            x509.NameAttribute(NameOID.COUNTRY_NAME, country),
        ]
    )

    now = datetime.now(timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=validity_days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=True,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage(
                [
                    ExtendedKeyUsageOID.CLIENT_AUTH,
                    ExtendedKeyUsageOID.CODE_SIGNING,
                ]
            ),
            critical=False,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(public_key),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(public_key),
            critical=False,
        )
    )

    certificate = builder.sign(private_key=private_key, algorithm=hashes.SHA256())
    fingerprint = certificate.fingerprint(hashes.SHA256()).hex()

    certificate_bytes = certificate.public_bytes(serialization.Encoding.PEM)
    private_key_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )

    certificate_path.write_bytes(certificate_bytes)
    private_key_path.write_bytes(private_key_bytes)

    pkcs12_path: Path | None = None
    if pfx_password is not None:
        friendly_name = pfx_name or org_name or cn_value
        pkcs12_bytes = pkcs12.serialize_key_and_certificates(
            name=friendly_name.encode("utf-8"),
            key=private_key,
            cert=certificate,
            cas=None,
            encryption_algorithm=serialization.BestAvailableEncryption(
                _password_to_bytes(pfx_password)
            ),
        )
        pkcs12_path = output_path / f"ksef-org-{normalized_nip}.pfx"
        pkcs12_path.write_bytes(pkcs12_bytes)

    return CertificateArtifacts(
        certificate_path=certificate_path,
        private_key_path=private_key_path,
        pkcs12_path=pkcs12_path,
        fingerprint_sha256=fingerprint,
    )


def _cli() -> None:
    parser = argparse.ArgumentParser(
        description="Generate a KSeF-compatible organization certificate"
    )
    parser.add_argument("nip", help="10 digit Polish NIP (numbers only)")
    parser.add_argument(
        "--org", dest="organization_name", help="Full organization name"
    )
    parser.add_argument("--cn", dest="common_name", help="Common Name (CN)")
    parser.add_argument(
        "--country", default="PL", help="ISO 3166-1 alpha-2 country code"
    )
    parser.add_argument("--output", default="cert", help="Directory to store PEM files")
    parser.add_argument(
        "--valid-days", type=int, default=365, help="Validity period in days"
    )
    parser.add_argument(
        "--key-size", type=int, default=3072, help="RSA key size in bits"
    )
    parser.add_argument(
        "--pfx-password",
        help="If provided, also emit a password-protected PKCS#12 (.pfx) bundle",
    )
    parser.add_argument(
        "--pfx-name",
        help="Optional friendly name to embed into the PKCS#12 bundle",
    )
    args = parser.parse_args()

    artifacts = create_cert_org(
        args.nip,
        organization_name=args.organization_name,
        common_name=args.common_name,
        country=args.country,
        output_dir=args.output,
        validity_days=args.valid_days,
        key_size=args.key_size,
        pfx_password=args.pfx_password,
        pfx_name=args.pfx_name,
    )
    print("Certificate written to:", artifacts.certificate_path)
    print("Private key written to:", artifacts.private_key_path)
    if artifacts.pkcs12_path:
        print("PKCS#12 bundle written to:", artifacts.pkcs12_path)
    print("SHA-256 fingerprint:", artifacts.fingerprint_sha256)


if __name__ == "__main__":
    _cli()
