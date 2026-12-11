"""Site identity and peer trust.

Each site generates its own identity: a TLS key and self-signed certificate for the mutually
authenticated channel, and a separate Ed25519 key that signs evidence. Two sites trust each
other by exchanging "peer files" that hold only the public halves. There is no shared
certificate authority: a site accepts exactly the certificates it was given, nothing else.
"""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import NameOID


def identity_dir(state: Path) -> Path:
    return Path(state) / "identity"


def peers_dir(state: Path) -> Path:
    path = Path(state) / "peers"
    path.mkdir(parents=True, exist_ok=True)
    return path


def _write_private(path: Path, data: bytes):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)


def create_identity(state: Path, site: str, names: list[str]) -> Path:
    """Generate this site's keys. `names` are the host names and addresses peers will dial."""
    out = identity_dir(state)
    out.mkdir(parents=True, exist_ok=True)
    pem = serialization.Encoding.PEM
    plain = serialization.NoEncryption()

    tls_key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, site)])
    sans = []
    for name in dict.fromkeys(["localhost", "127.0.0.1", *names]):
        try:
            sans.append(x509.IPAddress(ipaddress.ip_address(name)))
        except ValueError:
            sans.append(x509.DNSName(name))
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder()
            .subject_name(subject).issuer_name(subject)
            .public_key(tls_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=730))
            .add_extension(x509.SubjectAlternativeName(sans), critical=False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .sign(tls_key, hashes.SHA256()))
    _write_private(out / "tls.key", tls_key.private_bytes(pem, serialization.PrivateFormat.PKCS8, plain))
    (out / "tls.crt").write_bytes(cert.public_bytes(pem))

    signing = ed25519.Ed25519PrivateKey.generate()
    _write_private(out / "signing.key", signing.private_bytes(pem, serialization.PrivateFormat.PKCS8, plain))
    (out / "signing.pub").write_bytes(
        signing.public_key().public_bytes(pem, serialization.PublicFormat.SubjectPublicKeyInfo))
    return out


def has_identity(state: Path) -> bool:
    return (identity_dir(state) / "tls.crt").exists()


def cert_fingerprint(cert_pem: str) -> str:
    cert = x509.load_pem_x509_certificate(cert_pem.encode())
    return hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()


def der_fingerprint(der: bytes) -> str:
    return hashlib.sha256(der).hexdigest()


def own_peer_file(state: Path, site: str, url: str) -> dict:
    ident = identity_dir(state)
    return {"name": site, "url": url,
            "tls_cert": (ident / "tls.crt").read_text(),
            "signing_key": (ident / "signing.pub").read_text()}


def add_peer(state: Path, peer: dict, scopes: list[str], url: str | None = None) -> dict:
    for key in ("name", "tls_cert", "signing_key"):
        if key not in peer:
            raise SystemExit(f"Not a peer file: '{key}' is missing")
    record = {**peer, "scopes": scopes, "fingerprint": cert_fingerprint(peer["tls_cert"])}
    if url:
        record["url"] = url
    (peers_dir(state) / f"{peer['name']}.json").write_text(json.dumps(record, indent=2))
    return record


def load_peers(state: Path) -> dict[str, dict]:
    return {p.stem: json.loads(p.read_text()) for p in sorted(peers_dir(state).glob("*.json"))}


def sign(state: Path, body: bytes) -> str:
    key = serialization.load_pem_private_key((identity_dir(state) / "signing.key").read_bytes(), None)
    return base64.b64encode(key.sign(body)).decode()


def verify(signing_key_pem: str, body: bytes, signature_b64: str) -> bool:
    """True only if the signature over the exact bytes verifies under the given public key."""
    try:
        key = serialization.load_pem_public_key(signing_key_pem.encode())
        key.verify(base64.b64decode(signature_b64, validate=True), body)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def describe_cert(cert_pem: str) -> dict:
    """The fields of a certificate a person checks when deciding whether to trust it."""
    cert = x509.load_pem_x509_certificate(cert_pem.encode())
    try:
        sans = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        names = [str(n.value) for n in sans]
    except x509.ExtensionNotFound:
        names = []
    key = cert.public_key()
    kind = f"EC {key.curve.name}" if isinstance(key, ec.EllipticCurvePublicKey) else type(key).__name__
    return {"subject": cert.subject.rfc4514_string(), "issuer": cert.issuer.rfc4514_string(),
            "self_signed": cert.subject == cert.issuer, "names": names,
            "not_before": cert.not_valid_before_utc.strftime("%Y-%m-%d"),
            "not_after": cert.not_valid_after_utc.strftime("%Y-%m-%d"),
            "serial": format(cert.serial_number, "x"), "public_key": kind,
            "signature": cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else "",
            "sha256": cert_fingerprint(cert_pem)}


def describe_signing_key(public_pem: str) -> dict:
    key = serialization.load_pem_public_key(public_pem.encode())
    raw = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return {"algorithm": "Ed25519", "public_key_hex": raw.hex(), "sha256": hashlib.sha256(raw).hexdigest()}
