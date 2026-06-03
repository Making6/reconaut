"""Native TLS inspection: negotiate a connection and parse the served certificate.

Uses the standard library ``ssl`` module for the handshake and ``cryptography`` to
parse the DER certificate, so it works even against self-signed/expired certs (we
deliberately disable verification). The blocking socket work runs in a thread.
"""

from __future__ import annotations

import asyncio
import socket
import ssl
from dataclasses import dataclass, field
from datetime import datetime

from cryptography import x509
from cryptography.x509.oid import ExtensionOID, NameOID

from reconaut.utils.logging import get_logger

_log = get_logger("native.tls")


@dataclass
class TlsHandshake:
    """Result of a single TLS handshake and certificate inspection."""

    host: str
    port: int
    protocol: str | None = None
    cipher: str | None = None
    cipher_bits: int | None = None
    subject: str | None = None
    issuer: str | None = None
    sans: list[str] = field(default_factory=list)
    not_before: datetime | None = None
    not_after: datetime | None = None
    serial: str | None = None
    signature_algorithm: str | None = None
    key_type: str | None = None
    key_bits: int | None = None
    error: str | None = None


def _name_to_str(name: x509.Name) -> str | None:
    try:
        common_names = name.get_attributes_for_oid(NameOID.COMMON_NAME)
        if common_names:
            return str(common_names[0].value)
        return name.rfc4514_string()
    except Exception:  # pragma: no cover - defensive against odd encodings
        return None


def _inspect(host: str, port: int, timeout: float) -> TlsHandshake:
    result = TlsHandshake(host=host, port=port)
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE

    try:
        with (
            socket.create_connection((host, port), timeout=timeout) as sock,
            context.wrap_socket(sock, server_hostname=host) as tls_sock,
        ):
            result.protocol = tls_sock.version()
            cipher = tls_sock.cipher()
            if cipher:
                result.cipher = cipher[0]
                result.cipher_bits = cipher[2]
            der = tls_sock.getpeercert(binary_form=True)
    except (OSError, ssl.SSLError) as exc:
        result.error = str(exc)
        return result

    if not der:
        result.error = "no certificate presented"
        return result

    try:
        cert = x509.load_der_x509_certificate(der)
        result.subject = _name_to_str(cert.subject)
        result.issuer = _name_to_str(cert.issuer)
        result.serial = format(cert.serial_number, "x")
        sig_hash = cert.signature_hash_algorithm
        result.signature_algorithm = sig_hash.name if sig_hash is not None else None
        result.not_before = getattr(cert, "not_valid_before_utc", None)
        result.not_after = getattr(cert, "not_valid_after_utc", None)
        public_key = cert.public_key()
        result.key_type = type(public_key).__name__.removeprefix("_").removesuffix("PublicKey")
        result.key_bits = getattr(public_key, "key_size", None)
        try:
            ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
            san = ext.value
            if isinstance(san, x509.SubjectAlternativeName):
                result.sans = san.get_values_for_type(x509.DNSName)
        except x509.ExtensionNotFound:
            pass
    except Exception as exc:  # pragma: no cover - malformed certificate
        result.error = f"certificate parse error: {exc}"
    return result


async def inspect(host: str, port: int = 443, timeout: float = 10.0) -> TlsHandshake:
    """Inspect the TLS endpoint at ``host:port`` without blocking the event loop."""
    return await asyncio.to_thread(_inspect, host, port, timeout)
