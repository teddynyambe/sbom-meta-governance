"""A site's side of the certificate authority: join, and keep the peer list in step.

Joining replaces the site's self-signed certificate with one the authority signed. After that
the daemon copies the authority's directory into the peer list on a timer, so sites find and
trust each other without exchanging peer files.
"""
from __future__ import annotations

import http.client
import json
import os
import ssl
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from . import ca, pki


class EnrollmentError(Exception):
    pass


def root_path(state: Path) -> Path:
    return pki.identity_dir(state) / "ca.crt"


def request(url: str, path: str, root_pem: str | None, body: dict | None = None, timeout: float = 20,
            identity: Path | None = None) -> dict:
    """One call to the authority. root_pem=None skips certificate checking and is used only to
    fetch the root itself, whose fingerprint the caller must then check."""
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname:
        raise EnrollmentError(f"the authority's address must look like https://host:port, not '{url}'")
    if root_pem:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.load_verify_locations(cadata=root_pem)
    else:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    if identity is not None:                               # an enrolled site says who it is
        context.load_cert_chain(identity / "tls.crt", identity / "tls.key")
    conn = http.client.HTTPSConnection(parts.hostname, parts.port or 443, context=context, timeout=timeout)
    try:
        payload = json.dumps(body).encode() if body is not None else None
        conn.request("POST" if body is not None else "GET", path, body=payload,
                     headers={"Content-Type": "application/json"} if payload else {})
        response = conn.getresponse()
        data = response.read()
    except ssl.SSLCertVerificationError as err:
        raise EnrollmentError(f"the service at {url} did not present a certificate from the trusted root: "
                              f"{err.verify_message}")
    except (OSError, http.client.HTTPException) as err:
        raise EnrollmentError(f"cannot reach the authority at {url}: {err.__class__.__name__}: {err}")
    finally:
        conn.close()
    try:
        doc = json.loads(data)
    except ValueError:
        raise EnrollmentError(f"the authority answered HTTP {response.status} with something that is not JSON")
    if response.status != 200:
        raise EnrollmentError(f"the authority refused: {doc.get('error', response.status)}")
    return doc


def fetch_root(url: str) -> dict:
    """The authority's root certificate, not yet trusted: compare its fingerprint first."""
    doc = request(url, "/ca/v1/root", None)
    doc["sha256"] = ca.fingerprint(doc["root_cert"])       # computed here, never taken on trust
    return doc


def make_csr(state: Path, site: str, names: list[str], fields: dict) -> str:
    """A certificate signing request for this site's TLS key. Only the public key leaves."""
    key = serialization.load_pem_private_key((pki.identity_dir(state) / "tls.key").read_bytes(), None)
    attributes = [x509.NameAttribute(NameOID.COMMON_NAME, site)]
    for field, oid in ca.SUBJECT_FIELDS.items():
        if fields.get(field):
            attributes.append(x509.NameAttribute(oid, str(fields[field])))
    csr = (x509.CertificateSigningRequestBuilder()
           .subject_name(x509.Name(attributes))
           .add_extension(x509.SubjectAlternativeName(ca.general_names(["localhost", "127.0.0.1", *names])),
                          critical=False)
           .sign(key, hashes.SHA256()))
    return csr.public_bytes(serialization.Encoding.PEM).decode()


def check_issued(cert_pem: str, root_pem: str, name: str):
    """Raise unless the certificate was signed by the root, is in date and names the site."""
    cert = x509.load_pem_x509_certificate(cert_pem.encode())
    root = x509.load_pem_x509_certificate(root_pem.encode())
    try:
        cert.verify_directly_issued_by(root)
    except Exception:
        raise EnrollmentError(f"the certificate for '{name}' was not signed by the trusted root")
    now = datetime.now(timezone.utc)
    if not cert.not_valid_before_utc <= now <= cert.not_valid_after_utc:
        raise EnrollmentError(f"the certificate for '{name}' is not valid today")
    common = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    if not common or common[0].value != name:
        raise EnrollmentError(f"the certificate listed for '{name}' names a different site")


def join(cfg: dict, url: str, token: str, root: dict, names: list[str], fields: dict, new_key: bool = False) -> dict:
    """Enrol this site. `root` is the result of fetch_root, already accepted by the caller."""
    state = Path(cfg["state_dir"])
    ident = pki.identity_dir(state)
    if not pki.has_identity(state):
        raise EnrollmentError("this site has no identity yet; run smg init first")
    if new_key:
        key = ec.generate_private_key(ec.SECP256R1())
        pki._write_private(ident / "tls.key", key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    public_url = cfg["federation"].get("public_url", "")
    host = urlsplit(public_url).hostname
    names = list(dict.fromkeys([*names, *([host] if host else [])]))
    issued = request(url, "/ca/v1/enroll", root["root_cert"], {
        "site": cfg["site"], "token": token, "csr": make_csr(state, cfg["site"], names, fields),
        "signing_key": (ident / "signing.pub").read_text(), "url": public_url})
    if ca.fingerprint(issued["root_cert"]) != root["sha256"]:
        raise EnrollmentError("the authority returned a different root than the one accepted")
    check_issued(issued["tls_cert"], root["root_cert"], cfg["site"])
    old = (ident / "tls.crt").read_text()
    if "self-signed.crt" not in os.listdir(ident) and pki.describe_cert(old)["self_signed"]:
        (ident / "self-signed.crt").write_text(old)        # kept for reference; no longer presented
    (ident / "tls.crt").write_text(issued["tls_cert"])
    root_path(state).write_text(root["root_cert"])
    return issued


def standing(cfg: dict) -> dict:
    """Ask the authority, now, how this site's certificate stands.

    A certificate file cannot show a revocation: its dates never change. Whether the
    federation still accepts it is recorded in the authority's directory, so that is asked.
    Returns {"state": "valid" | "revoked" | "superseded" | "not_listed" | "expired" | "unknown", "detail": str}.
    """
    state = Path(cfg["state_dir"])
    conf = cfg["federation"].get("ca") or {}
    ident = pki.identity_dir(state)
    own = (ident / "tls.crt").read_text()
    try:
        check_issued(own, root_path(state).read_text(), cfg["site"])
    except EnrollmentError as err:
        return {"state": "expired" if "not valid today" in str(err) else "unknown", "detail": str(err)}
    try:
        doc = request(conf["url"], "/ca/v1/sites", root_path(state).read_text(),
                      timeout=float(cfg["federation"]["timeout"]), identity=ident)
    except EnrollmentError as err:
        return {"state": "unknown", "detail": f"the authority could not be asked: {err}"}
    entry = next((s for s in doc.get("sites", []) if s.get("name") == cfg["site"]), None)
    if entry is None:
        return {"state": "not_listed", "detail": "the authority's directory does not list this site"}
    if entry.get("revoked"):
        return {"state": "revoked", "detail": f"revoked by the authority on {entry['revoked']}; "
                                              "other sites refuse this site's requests and answers"}
    if entry.get("sha256") != pki.cert_fingerprint(own):
        return {"state": "superseded", "detail": "the directory lists a newer certificate for this site name"}
    return {"state": "valid", "detail": "signed by the root, in date and listed in the authority's directory"}


def sync(cfg: dict, log=print) -> dict:
    """Copy the authority's directory into the peer list. Returns {"added": [...], "removed": [...]}.

    A listed site becomes a peer once its certificate is checked against the root. A site that
    is revoked or no longer listed stops being a peer. Peers added by hand are left alone, and
    what was set locally for a peer (its scopes, or a different address) is kept.
    """
    state = Path(cfg["state_dir"])
    conf = cfg["federation"].get("ca") or {}
    if not conf.get("url") or not root_path(state).exists():
        return {"added": [], "removed": []}
    root_pem = root_path(state).read_text()
    ident = pki.identity_dir(state)
    issued = not pki.describe_cert((ident / "tls.crt").read_text())["self_signed"]
    doc = request(conf["url"], "/ca/v1/sites", root_pem, timeout=float(cfg["federation"]["timeout"]),
                  identity=ident if issued else None)
    directory = pki.peers_dir(state)
    known = pki.load_peers(state)
    added, removed, listed = [], [], set()
    for site in doc.get("sites", []):
        name = site.get("name")
        if name == cfg["site"] and site.get("revoked"):
            log(f"authority directory: THIS SITE was revoked on {site['revoked']}; peers will refuse it")
        if not name or name == cfg["site"] or site.get("revoked"):
            continue
        try:
            check_issued(site["tls_cert"], root_pem, name)
        except (EnrollmentError, KeyError, ValueError) as err:
            log(f"authority directory: ignoring '{name}': {err}")
            continue
        listed.add(name)
        before = known.get(name, {})
        local = dict(before.get("local") or {})
        if before and not before.get("ca") and before.get("url") and before["url"] != site.get("url"):
            local.setdefault("url", before["url"])          # a hand-set address (a tunnel) stays
        if before and not before.get("ca"):
            local.setdefault("scopes", before.get("scopes", []))
        record = {"name": name, "url": local.get("url") or site.get("url", ""),
                  "directory_url": site.get("url", ""), "tls_cert": site["tls_cert"],
                  "signing_key": site["signing_key"], "fingerprint": pki.cert_fingerprint(site["tls_cert"]),
                  "scopes": local.get("scopes") or list(conf.get("scopes") or ["sbom"]),
                  "ca": True, "local": local}
        if record != before:
            (directory / f"{name}.json").write_text(json.dumps(record, indent=2))
            if not before or before.get("fingerprint") != record["fingerprint"] or not before.get("ca"):
                added.append(name)
    for name, peer in known.items():
        if peer.get("ca") and name not in listed:
            (directory / f"{name}.json").unlink(missing_ok=True)
            removed.append(name)
    return {"added": added, "removed": removed}
