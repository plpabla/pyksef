"""XAdES helper utilities tailored for KSeF authentication payloads."""

from __future__ import annotations

from pathlib import Path
from typing import List, Optional, Sequence, Tuple

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import pkcs12
from lxml import etree
from signxml import methods
from signxml.xades import XAdESDataObjectFormat, XAdESSigner

XADES_C14N = "http://www.w3.org/2006/12/xml-c14n11"


class SigningMaterialError(RuntimeError):
    """Raised when the PKCS#12 container is missing required data."""


def _as_password_bytes(password: Optional[str | bytes]) -> Optional[bytes]:
    if password is None:
        return None
    if isinstance(password, bytes):
        return password
    return password.encode("utf-8")


def _load_pkcs12_bundle(bundle_path: Path, password: Optional[str | bytes]):
    data = bundle_path.read_bytes()
    key, certificate, cert_chain = pkcs12.load_key_and_certificates(
        data, _as_password_bytes(password)
    )
    if key is None or certificate is None:
        raise SigningMaterialError(
            "PKCS#12 bundle must contain both the private key and the signing certificate"
        )
    key_bytes = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    if cert_chain is None:
        cert_chain = []
    full_chain: List[x509.Certificate] = [certificate, *cert_chain]
    pem_chain = [
        cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
        for cert in full_chain
    ]
    return key_bytes, pem_chain


def _discover_reference(
    root: etree._Element, reference_id: Optional[str]
) -> Tuple[Optional[str], Optional[str]]:
    candidate_attributes = ("Id", "ID", "id", "xml:id")
    if reference_id:
        for attribute_name in candidate_attributes:
            if root.get(attribute_name) == reference_id:
                return reference_id, attribute_name
        raise ValueError(
            "reference_id was provided, but no matching attribute was found on the root element"
        )
    for attribute_name in candidate_attributes:
        value = root.get(attribute_name)
        if value:
            return value, attribute_name
    return None, None


def sign_xml(
    xml: str,
    cert_loc: str | Path,
    password: Optional[str | bytes] = None,
    *,
    reference_id: Optional[str] = None,
    mime_type: str = "text/xml",
    description: str = "KSeF payload",
    claimed_roles: Optional[Sequence[str]] = None,
) -> str:
    """Produce an enveloped XAdES-BES signature for the provided XML payload."""

    document_root = etree.fromstring(xml.encode("utf-8"))
    target_reference, id_attr = _discover_reference(document_root, reference_id)

    key_bytes, pem_chain = _load_pkcs12_bundle(Path(cert_loc), password)

    data_object_format = XAdESDataObjectFormat(
        Description=description, MimeType=mime_type
    )
    signer = XAdESSigner(
        method=methods.enveloped,
        signature_algorithm="rsa-sha256",
        digest_algorithm="sha256",
        c14n_algorithm=XADES_C14N,
        claimed_roles=list(claimed_roles) if claimed_roles else None,
        data_object_format=data_object_format,
    )

    sign_kwargs = dict(
        data=document_root,
        key=key_bytes,
        cert=pem_chain,
        always_add_key_value=False,
    )
    if target_reference is not None:
        sign_kwargs["reference_uri"] = f"#{target_reference}"
    if id_attr is not None:
        sign_kwargs["id_attribute"] = id_attr

    signed_root = signer.sign(**sign_kwargs)

    return etree.tostring(signed_root, encoding="utf-8", xml_declaration=True).decode(
        "utf-8"
    )


__all__ = ["sign_xml", "SigningMaterialError", "XADES_C14N"]
