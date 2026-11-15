"""Per-command TLS identity for the egress broker; only the public CA reaches the plugin."""

from __future__ import annotations

import ipaddress
import ssl
import sys
import tempfile
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

CA_VARIABLE = "SARASEC_EGRESS_CA"
CA_VARIABLES = (CA_VARIABLE, "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE")


def _builder(
    subject: x509.Name, issuer: x509.Name, key: ec.EllipticCurvePrivateKey
) -> x509.CertificateBuilder:
    now = datetime.now(UTC)
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=1))
    )


def _load_identity(context: ssl.SSLContext, pem: bytes) -> None:
    # POSIX sandboxes allow reads across the filesystem. Load the leaf identity from an
    # anonymous file, so even another running plugin cannot find a private key by pathname.
    if sys.platform != "win32":
        # Separate handles: on macOS /dev/fd shares the file offset with the handle,
        # and OpenSSL opens the certificate and private key independently.
        with tempfile.TemporaryFile() as cert_file, tempfile.TemporaryFile() as key_file:
            for identity in (cert_file, key_file):
                identity.write(pem)
                identity.flush()
                identity.seek(0)
            context.load_cert_chain(f"/dev/fd/{cert_file.fileno()}", f"/dev/fd/{key_file.fileno()}")
    else:  # TLS unit tests only; network-granted commands are refused on Windows.
        with tempfile.TemporaryDirectory(prefix="sarasec-tls-") as tmp:
            identity_path = Path(tmp) / "identity.pem"
            identity_path.write_bytes(pem)
            context.load_cert_chain(identity_path)


class EgressTLS:
    """Preload certificates before starting a command, then discard the signing key.

    Upstream trust comes from the host's default trust store, never this per-command CA
    or the plugin's environment. Contexts are immutable once exposed to broker threads.
    """

    def __init__(self, hosts: Iterable[str]) -> None:
        ca_key = ec.generate_private_key(ec.SECP256R1())
        ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SaraSec command CA")])
        ca = (
            _builder(ca_name, ca_name, ca_key)
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(
                x509.KeyUsage(False, False, False, False, False, True, True, False, False),
                critical=True,
            )
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), False)
            .sign(ca_key, hashes.SHA256())
        )
        self.ca_pem = ca.public_bytes(serialization.Encoding.PEM)
        self.contexts: dict[str, ssl.SSLContext] = {}
        for host in set(hosts):
            key = ec.generate_private_key(ec.SECP256R1())
            try:
                name: x509.GeneralName = x509.IPAddress(ipaddress.ip_address(host))
            except ValueError:
                name = x509.DNSName(host)
            leaf = (
                _builder(
                    x509.Name(
                        [x509.NameAttribute(NameOID.COMMON_NAME, "SaraSec inspected endpoint")]
                    ),
                    ca_name,
                    key,
                )
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
                .add_extension(x509.SubjectAlternativeName([name]), False)
                .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False)
                .add_extension(
                    x509.KeyUsage(True, False, False, False, False, False, False, False, False),
                    True,
                )
                .add_extension(
                    x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), False
                )
                .sign(ca_key, hashes.SHA256())
            )
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.set_alpn_protocols(["http/1.1"])
            pem = leaf.public_bytes(serialization.Encoding.PEM) + key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
            _load_identity(context, pem)
            self.contexts[host] = context
        self.upstream = ssl.create_default_context()
        self.upstream.minimum_version = ssl.TLSVersion.TLSv1_2
        self.upstream.set_alpn_protocols(["http/1.1"])
