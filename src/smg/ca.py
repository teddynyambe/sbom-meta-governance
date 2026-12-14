"""Certificate authority service: one root of trust for a federation of sites.

Without it, two sites trust each other by exchanging peer files by hand. With it:

  - the authority holds a root key and certificate;
  - a site sends a certificate signing request (CSR) with a one-time enrolment token, and the
    authority returns a certificate signed by the root;
  - the authority publishes a directory of enrolled sites (name, address, certificate, signing
    key), which every site's daemon copies into its peer list. Nobody copies peer files.

The authority decides who may join (tokens) and who no longer may (revocation). It never sees a
site's private keys: the CSR carries only the public key.

State, in one directory (a Docker volume in the container):
    root.key  root.crt        the root of trust
    server.key  server.crt    the certificate of this HTTPS service, issued by the root
    tokens.json               enrolment tokens not yet used (stored hashed)
    sites.json                the directory
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import ssl
import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

ROOT_DAYS = 3650
LEAF_DAYS = 365
TOKEN_HOURS = 24
SITE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")
# Subject fields a site may put in its CSR. The common name must be the site's name.
SUBJECT_FIELDS = {"organization": NameOID.ORGANIZATION_NAME, "unit": NameOID.ORGANIZATIONAL_UNIT_NAME,
                  "country": NameOID.COUNTRY_NAME, "state": NameOID.STATE_OR_PROVINCE_NAME,
                  "locality": NameOID.LOCALITY_NAME, "email": NameOID.EMAIL_ADDRESS}
_ALLOWED_OIDS = {NameOID.COMMON_NAME, *SUBJECT_FIELDS.values()}
PEM = serialization.Encoding.PEM
_lock = threading.Lock()


class CAError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


def default_dir() -> Path:
    return Path(os.environ.get("SMG_CA_DIR", "~/.local/share/smg-ca")).expanduser()


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _stamp(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def _write_private(path: Path, data: bytes):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)


def _read_json(path: Path) -> dict:
    return json.loads(path.read_text()) if path.exists() else {}


def _write_json(path: Path, data: dict):
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=1))
    tmp.replace(path)


def general_names(names) -> list:
    out = []
    for name in dict.fromkeys(names):
        try:
            out.append(x509.IPAddress(ipaddress.ip_address(name)))
        except ValueError:
            out.append(x509.DNSName(name))
    return out


def fingerprint(cert_pem: str) -> str:
    cert = x509.load_pem_x509_certificate(cert_pem.encode())
    return hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()


def _root(directory: Path):
    if not (directory / "root.crt").exists():
        raise CAError(500, f"no certificate authority in {directory}; create one with: smg ca init")
    key = serialization.load_pem_private_key((directory / "root.key").read_bytes(), None)
    return key, x509.load_pem_x509_certificate((directory / "root.crt").read_bytes())


def _issue(root_key, root_cert, public_key, subject: x509.Name, sans: list, days: int) -> x509.Certificate:
    now = _now()
    builder = (x509.CertificateBuilder()
               .subject_name(subject).issuer_name(root_cert.subject)
               .public_key(public_key)
               .serial_number(x509.random_serial_number())
               .not_valid_before(now - timedelta(minutes=5))
               .not_valid_after(now + timedelta(days=days))
               .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
               .add_extension(x509.KeyUsage(digital_signature=True, key_encipherment=False, content_commitment=False,
                                            data_encipherment=False, key_agreement=True, key_cert_sign=False,
                                            crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
               .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]),
                              critical=False)
               .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(root_cert.public_key()), critical=False)
               .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False))
    if sans:
        builder = builder.add_extension(x509.SubjectAlternativeName(sans), critical=False)
    return builder.sign(root_key, hashes.SHA256())


def init(directory: Path, name: str, sans: list[str], force: bool = False) -> str:
    """Create the root of trust and this service's own certificate. Returns the root fingerprint."""
    directory.mkdir(parents=True, exist_ok=True)
    if (directory / "root.crt").exists() and not force:
        raise CAError(409, f"{directory} already holds a certificate authority (use --force to replace it; "
                           "every site would then have to enrol again)")
    plain = serialization.NoEncryption()
    root_key = ec.generate_private_key(ec.SECP384R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = _now()
    root_cert = (x509.CertificateBuilder()
                 .subject_name(subject).issuer_name(subject)
                 .public_key(root_key.public_key())
                 .serial_number(x509.random_serial_number())
                 .not_valid_before(now - timedelta(minutes=5))
                 .not_valid_after(now + timedelta(days=ROOT_DAYS))
                 .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                 .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True,
                                              key_encipherment=False, content_commitment=False,
                                              data_encipherment=False, key_agreement=False,
                                              encipher_only=False, decipher_only=False), critical=True)
                 .add_extension(x509.SubjectKeyIdentifier.from_public_key(root_key.public_key()), critical=False)
                 .sign(root_key, hashes.SHA384()))
    _write_private(directory / "root.key", root_key.private_bytes(PEM, serialization.PrivateFormat.PKCS8, plain))
    (directory / "root.crt").write_bytes(root_cert.public_bytes(PEM))
    server_key = ec.generate_private_key(ec.SECP256R1())
    server_cert = _issue(root_key, root_cert, server_key.public_key(),
                         x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"{name} service")]),
                         general_names(["localhost", "127.0.0.1", *sans]), LEAF_DAYS)
    _write_private(directory / "server.key", server_key.private_bytes(PEM, serialization.PrivateFormat.PKCS8, plain))
    (directory / "server.crt").write_bytes(server_cert.public_bytes(PEM))
    _write_json(directory / "sites.json", {})
    _write_json(directory / "tokens.json", {})
    return fingerprint((directory / "root.crt").read_text())


def root_info(directory: Path) -> dict:
    _, cert = _root(directory)
    pem = (directory / "root.crt").read_text()
    return {"name": cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value,
            "root_cert": pem, "sha256": fingerprint(pem),
            "not_after": cert.not_valid_after_utc.strftime("%Y-%m-%d")}


def new_token(directory: Path, site: str) -> str:
    """A one-time token that lets the named site enrol. Shown once; only its hash is kept."""
    if not SITE_NAME.match(site):
        raise CAError(400, "a site name is letters, digits, '.', '_' or '-'")
    _root(directory)
    token = secrets.token_urlsafe(24)
    with _lock:
        tokens = _read_json(directory / "tokens.json")
        tokens[site] = {"sha256": hashlib.sha256(token.encode()).hexdigest(),
                        "expires": _stamp(_now() + timedelta(hours=TOKEN_HOURS))}
        _write_json(directory / "tokens.json", tokens)
    return token


def enroll(directory: Path, site: str, token: str, csr_pem: str, signing_key_pem: str, url: str = "") -> dict:
    """Check the token and the request, sign the certificate and list the site in the directory."""
    if not isinstance(site, str) or not SITE_NAME.match(site):
        raise CAError(400, "invalid site name")
    root_key, root_cert = _root(directory)
    try:
        csr = x509.load_pem_x509_csr(str(csr_pem).encode())
    except ValueError:
        raise CAError(400, "the certificate signing request is not valid PEM")
    if not csr.is_signature_valid:
        raise CAError(400, "the certificate signing request is not signed by the key it carries")
    names = csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    if len(names) != 1 or names[0].value != site:
        raise CAError(400, f"the request's common name must be the site name '{site}'")
    unknown = [a.oid.dotted_string for a in csr.subject if a.oid not in _ALLOWED_OIDS]
    if unknown:
        raise CAError(400, f"subject fields not accepted: {', '.join(unknown)}")
    public = csr.public_key()
    if isinstance(public, rsa.RSAPublicKey):
        if public.key_size < 2048:
            raise CAError(400, "RSA keys must be at least 2048 bits")
    elif not isinstance(public, ec.EllipticCurvePublicKey):
        raise CAError(400, "the key must be elliptic-curve or RSA")
    try:
        signing = serialization.load_pem_public_key(str(signing_key_pem).encode())
    except ValueError:
        signing = None
    if not isinstance(signing, ed25519.Ed25519PublicKey):
        raise CAError(400, "signing_key must be an Ed25519 public key in PEM")
    if url and not re.match(r"^https://[^\s/]+(:\d+)?/?$", str(url)):
        raise CAError(400, "url must look like https://host:port")
    try:
        sans = list(csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value)
    except x509.ExtensionNotFound:
        sans = []
    with _lock:
        tokens = _read_json(directory / "tokens.json")
        entry = tokens.get(site)
        given = hashlib.sha256(str(token).encode()).hexdigest()
        if not entry or not hmac.compare_digest(entry["sha256"], given):
            raise CAError(403, f"no valid enrolment token for site '{site}'")
        if entry["expires"] < _stamp(_now()):
            tokens.pop(site)
            _write_json(directory / "tokens.json", tokens)
            raise CAError(403, "the enrolment token has expired; ask the authority for a new one")
        cert = _issue(root_key, root_cert, public, csr.subject, sans, LEAF_DAYS)
        pem = cert.public_bytes(PEM).decode()
        sites = _read_json(directory / "sites.json")
        sites[site] = {"name": site, "url": str(url or "").rstrip("/"), "tls_cert": pem,
                       "signing_key": str(signing_key_pem), "subject": cert.subject.rfc4514_string(),
                       "serial": format(cert.serial_number, "x"), "sha256": fingerprint(pem),
                       "issued": _stamp(_now()), "not_after": _stamp(cert.not_valid_after_utc), "revoked": ""}
        _write_json(directory / "sites.json", sites)
        tokens.pop(site)                                   # a token works once
        _write_json(directory / "tokens.json", tokens)
    return {"site": site, "tls_cert": pem, "root_cert": (directory / "root.crt").read_text(),
            "not_after": sites[site]["not_after"]}


def listing(directory: Path) -> dict:
    with _lock:
        sites = _read_json(directory / "sites.json")
    return {"authority": root_info(directory)["name"], "generated": _stamp(_now()),
            "sites": sorted(sites.values(), key=lambda s: s["name"])}


def revoke(directory: Path, site: str) -> dict:
    """Un-enrol a site: cancel a token it has not used yet and revoke its certificate."""
    with _lock:
        tokens = _read_json(directory / "tokens.json")
        cancelled = tokens.pop(site, None) is not None
        if cancelled:
            _write_json(directory / "tokens.json", tokens)
        sites = _read_json(directory / "sites.json")
        revoked = site in sites and not sites[site]["revoked"]
        if revoked:
            sites[site]["revoked"] = _stamp(_now())
            _write_json(directory / "sites.json", sites)
    return {"token_cancelled": cancelled, "revoked": revoked}


# -- the HTTPS service -----------------------------------------------------------------------
# The first word of every log line is a keyword; these are the colours a terminal shows it in.
LOG_COLORS = {"ISSUED": 32, "JOINED": 32, "STARTED": 32, "CREATED": 32,     # green
              "REFUSED": 31, "REJECTED": 31, "REVOKED": 31, "ERROR": 31,      # red
              "TOKEN": 33, "CSR": 33, "CANCELLED": 33, "STOPPED": 33,         # yellow
              "CONNECTED": 36, "DIRECTORY": 36, "ROOT": 36}                   # cyan


def format_log(message: str, color: bool = False, now: time.struct_time | None = None) -> str:
    """One log line: '# HH:MM KEYWORD what happened'."""
    stamp = time.strftime("# %H:%M", now or time.localtime())
    word, _, rest = message.partition(" ")
    if color and word in LOG_COLORS:
        return f"\033[2m{stamp}\033[0m \033[1;{LOG_COLORS[word]}m{word}\033[0m {rest}".rstrip()
    return f"{stamp} {message}"


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "smg-ca/1"

    def setup(self):
        self.request.settimeout(30)
        self.request = self.server.context.wrap_socket(self.request, server_side=True)
        super().setup()
        # An enrolled site presents its certificate, so the log can name it. A site that is
        # about to enrol has none yet.
        subject = (self.request.getpeercert() or {}).get("subject", ())
        self.site = next((value for group in subject for key, value in group if key == "commonName"), None)
        self.label = self.site or self.client_address[0]   # how the log names this client

    def log_message(self, *args):
        pass

    def reply(self, status: int, doc: dict):
        body = json.dumps(doc, indent=1).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        log = self.server.log
        try:
            if self.path == "/ca/v1/root":
                log(f"CONNECTED {self.label} {self.request.version()}, wants root cert")
                return self.reply(200, root_info(self.server.directory))
            if self.path == "/ca/v1/sites":
                doc = listing(self.server.directory)
                active = [s["name"] for s in doc["sites"] if not s["revoked"]]
                version = hashlib.sha256(json.dumps(doc["sites"], sort_keys=True).encode()).hexdigest()
                key = self.site or self.client_address[0]
                seen = self.server.seen.get(key)
                if seen is None and self.site:
                    log(f"JOINED {self.site} now sees: "
                        f"{', '.join(n for n in active if n != self.site) or 'no other site yet'}")
                elif seen != version:
                    log(f"DIRECTORY for {self.label}: "
                        f"{', '.join(n for n in active if n != self.site) or 'no other site'}")
                self.server.seen[key] = version
                return self.reply(200, doc)
            log(f"CONNECTED {self.label}: GET {self.path}, no such endpoint")
            self.reply(404, {"error": "no such endpoint"})
        except CAError as err:
            log(f"ERROR {self.label}: {err}")
            self.reply(err.status, {"error": str(err)})

    def do_POST(self):
        log = self.server.log
        if self.path != "/ca/v1/enroll":
            return self.reply(404, {"error": "no such endpoint"})
        length = int(self.headers.get("Content-Length") or 0)
        if not 0 < length <= 65536:
            return self.reply(413, {"error": "request body missing or too large"})
        try:
            body = json.loads(self.rfile.read(length))
        except ValueError:
            log(f"REFUSED {self.client_address[0]}: the body is not JSON")
            return self.reply(400, {"error": "the body is not JSON"})
        site = body.get("site")
        try:
            csr = x509.load_pem_x509_csr(str(body.get("csr", "")).encode())
            names = [str(n.value) for n in csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value]
            public = [n for n in names if n not in ("localhost", "127.0.0.1", "::1")]
            asked = ", ".join(public) or "local names only"     # every site also asks for localhost
        except Exception:
            asked = "request not readable"
        log(f"CSR {site}: {asked}")
        try:
            issued = enroll(self.server.directory, site, body.get("token", ""), body.get("csr", ""),
                            body.get("signing_key", ""), body.get("url", ""))
        except CAError as err:
            log(f"REFUSED {site}: " + str(err).replace(f" for site '{site}'", ""))
            return self.reply(err.status, {"error": str(err)})
        entry = _read_json(self.server.directory / "sites.json")[issued["site"]]
        log(f"ISSUED {issued['site']} cert {entry['serial'][:6]} to {issued['not_after'][:10]}")
        self.reply(200, issued)


class _Server(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        import sys
        err = sys.exc_info()[1]
        if isinstance(err, ssl.SSLError):
            self.log(f"REJECTED {client_address[0]}: TLS handshake failed "
                     f"({getattr(err, 'reason', None) or err.__class__.__name__})")


def _watch(server: _Server):
    """Report what the operator does with `smg ca token` and `smg ca revoke`, which run as
    separate commands and change the files this service reads."""
    def state():
        tokens = _read_json(server.directory / "tokens.json")
        sites = _read_json(server.directory / "sites.json")
        return ({n: t["sha256"] for n, t in tokens.items()}, {n for n, s in sites.items() if s["revoked"]})
    tokens, revoked = state()
    enrolled_before = set(_read_json(server.directory / "sites.json"))
    while not server.stopping.wait(1.0):
        try:
            now_tokens, now_revoked = state()
        except (OSError, ValueError):
            continue                                       # a file is being rewritten; look again
        enrolled = set(_read_json(server.directory / "sites.json"))
        for name in set(tokens) - set(now_tokens) - enrolled_before:
            if name not in enrolled:
                server.log(f"CANCELLED unused token for {name}")
        for name, digest in now_tokens.items():
            if tokens.get(name) != digest:
                server.log(f"TOKEN created for {name} (one use, {TOKEN_HOURS} h)"
                           + (", a renewal" if name in enrolled else ""))
        for name in now_revoked - revoked:
            server.log(f"REVOKED {name}; sites drop it at next check")
        tokens, revoked, enrolled_before = now_tokens, now_revoked, enrolled


def make_server(directory: Path, host: str, port: int, log=print) -> _Server:
    _, root_cert = _root(directory)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(directory / "server.crt", directory / "server.key")
    context.load_verify_locations(cadata=(directory / "root.crt").read_text())
    context.verify_mode = ssl.CERT_OPTIONAL                # enrolled sites identify themselves
    server = _Server((host, port), _Handler)
    server.context, server.directory, server.log = context, directory, log
    server.seen = {}                                       # site -> directory version it last received
    server.stopping = threading.Event()
    threading.Thread(target=_watch, args=(server,), daemon=True, name="ca-watch").start()
    return server
