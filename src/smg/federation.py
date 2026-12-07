"""Federated SBOM queries between sites.

Producer side  an HTTPS listener that requires TLS 1.3 and a client certificate it was given in
               a peer file. Every SBOM it returns is CycloneDX JSON, signed over the exact bytes.
Consumer side  fetches a component's SBOM from a peer, verifies the signature against the key
               pinned for that peer, and only then adds it to the local graph with its origin,
               issue time and receipt time.

A subscription is a (peer, component) pair that is re-queried on a timer, so a version change at
the producer shows up in the consumer's graph without anyone asking again.
"""
from __future__ import annotations

import http.client
import json
import ssl
import threading
import time
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from rdflib import Literal
from rdflib.namespace import PROV, RDF, RDFS

from . import pki
from .model import (DATA, SSC, Observation, add_component, add_node, component_iri, new_graph, now_iso, slug,
                    timestamp)

SIGNATURE_HEADER = "X-SMG-Signature"
SIGNER_HEADER = "X-SMG-Signer"


def purl(name: str, version: str) -> str:
    return f"pkg:generic/{name}@{version}"


# ---------------------------------------------------------------------------------------------
# Producer
# ---------------------------------------------------------------------------------------------
def build_sbom(store, site: str, name: str, env: str = "build") -> dict | None:
    """CycloneDX document for one component and everything it transitively depends on."""
    with store.lock:
        holders = store.lookup(name, kinds=(env,))
        if not holders:
            return None
        source = holders[0][0]
        index = store.indexes[source]
        # An operating environment records what is installed; its dependency edges are taken from
        # the same collector's build environment wherever the version is the one installed.
        twin = store.indexes.get(source.rsplit("/", 1)[0] + "/build", {}) if env == "operating" else {}

        def deps(n):
            own = index[n]["deps"]
            if not own and n in twin and twin[n]["version"] == index[n]["version"]:
                own = twin[n]["deps"]
            return [d for d in own if d in index]

        order, seen = [name], {name}
        for current in order:                              # breadth-first over dependsOn
            for dep in deps(current):
                if dep not in seen:
                    seen.add(dep)
                    order.append(dep)

        def component(n):
            v = index[n]["version"]
            return {"type": "library", "bom-ref": purl(n, v), "name": n, "version": v, "purl": purl(n, v)}

        return {
            "bomFormat": "CycloneDX", "specVersion": "1.5",
            "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
            "metadata": {
                "timestamp": now_iso(),
                "component": component(name),
                "properties": [{"name": "smg:site", "value": site},
                               {"name": "smg:source", "value": source},
                               {"name": "smg:environment", "value": env}],
            },
            "components": [component(n) for n in order[1:]],
            "dependencies": [{"ref": purl(n, index[n]["version"]),
                              "dependsOn": [purl(d, index[d]["version"]) for d in deps(n)]}
                             for n in order],
        }


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "smg-federation/1"

    def setup(self):
        # The TLS handshake runs here, in this connection's thread, so a slow or hostile client
        # cannot stall the listener.
        # A time limit, so a client that connects and then goes silent does not hold a thread.
        self.request.settimeout(60)
        self.request = self.server.fed.context().wrap_socket(self.request, server_side=True)
        super().setup()
        fingerprint = pki.der_fingerprint(self.request.getpeercert(binary_form=True))
        self.peer = self.server.fed.peer_by_fingerprint(fingerprint)
        self.peer_name = self.peer["name"] if self.peer else "unknown"
        self.server.fed.log(f"TLS {self.request.version()} established with {self.peer_name} "
                            f"({self.client_address[0]})")

    def log_message(self, *args):
        pass

    def reply(self, status: int, doc: dict, sign: bool = False):
        body = json.dumps(doc, indent=2).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if sign:
            self.send_header(SIGNATURE_HEADER, pki.sign(self.server.fed.state, body))
            self.send_header(SIGNER_HEADER, self.server.fed.site)
        self.end_headers()
        self.wfile.write(body)
        self.server.fed.log(f"{self.peer_name}  GET {self.path}  -> HTTP {status}"
                            f"{'  (signed)' if sign else ''}")

    def allowed(self, scope: str) -> bool:
        ok = bool(self.peer) and scope in self.peer.get("scopes", [])
        if not ok:
            self.server.fed.log(f"authorization: {self.peer_name} lacks scope '{scope}', DENY")
            self.reply(403, {"error": f"not authorised for scope '{scope}'"})
        return ok

    def do_GET(self):
        fed, url = self.server.fed, urlsplit(self.path)
        query = parse_qs(url.query)
        parts = [p for p in url.path.split("/") if p]
        if parts[:2] != ["federation", "v1"]:
            return self.reply(404, {"error": "no such endpoint"})
        rest = parts[2:]
        if rest == ["hello"]:
            return self.reply(200, {"site": fed.site, "you": self.peer_name, "tls": self.request.version(),
                                    "scopes": (self.peer or {}).get("scopes", [])})
        if rest == ["components"]:
            if self.allowed("sbom"):
                prefix = query.get("prefix", [""])[0]
                with fed.store.lock:
                    names = sorted({n for s in fed.store.sources(("build", "operating"))
                                    for n in fed.store.indexes[s] if n.startswith(prefix)})
                self.reply(200, {"site": fed.site, "components": names[:500]}, sign=True)
            return
        if len(rest) == 3 and rest[0] == "components" and rest[2] == "sbom":
            if self.allowed("sbom"):
                env = query.get("env", ["build"])[0]
                doc = build_sbom(fed.store, fed.site, rest[1], env if env in ("build", "operating") else "build")
                if doc is None:
                    self.reply(404, {"error": f"no evidence for component '{rest[1]}'"})
                else:
                    self.reply(200, doc, sign=True)
            return
        if rest == ["build-details"]:
            if self.allowed("build-details"):
                self.reply(200, {"site": fed.site, "sources": fed.store.counts()}, sign=True)
            return
        self.reply(404, {"error": "no such endpoint"})


class _Server(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        import sys
        err = sys.exc_info()[1]
        if isinstance(err, (ssl.SSLError, OSError)):
            reason = getattr(err, "reason", None) or str(err)
            self.fed.log(f"TLS handshake rejected from {client_address[0]}: {reason}")
        else:
            super().handle_error(request, client_address)


# ---------------------------------------------------------------------------------------------
# Consumer
# ---------------------------------------------------------------------------------------------
class FetchResult:
    def __init__(self, status: str, detail: str = "", doc: dict | None = None, body: bytes = b"", http: int = 0):
        self.status, self.detail, self.doc, self.body, self.http = status, detail, doc, body, http

    @property
    def ok(self):
        return self.status == "ok"


def sbom_to_observation(doc: dict, peer: str, received: str) -> Observation:
    """Map a verified CycloneDX document into graph facts, keeping where and when it came from."""
    root = doc["metadata"]["component"]
    issued = doc["metadata"].get("timestamp")
    by_ref = {c["bom-ref"]: c for c in [root, *doc.get("components", [])]}
    g = new_graph()
    site = add_node(g, DATA[f"site_{slug(peer)}"], PROV.Agent, f"{peer} (peer site)")
    evidence = add_node(g, DATA[f"evidence_{slug(peer)}_{slug(root['name'])}"], SSC.Evidence,
                        f"SBOM of {root['name']} from {peer}")
    g.add((evidence, PROV.wasAttributedTo, site))
    g.add((evidence, RDFS.comment, Literal(f"Signature verified against the pinned signing key of {peer}")))
    if issued:
        g.add((evidence, SSC.hasTimestamp, timestamp(issued)))
    retrieval = DATA[f"retrieval_{slug(peer)}_{slug(root['name'])}"]
    g.add((retrieval, RDF.type, PROV.Activity))
    g.add((retrieval, RDFS.label, Literal(f"federated query to {peer}")))
    g.add((retrieval, PROV.used, evidence))
    g.add((retrieval, PROV.endedAtTime, timestamp(received)))

    index = {}
    for comp in by_ref.values():
        g.add((add_component(g, comp["name"], comp["version"]), PROV.hadPrimarySource, evidence))
        index[comp["name"]] = {"version": comp["version"], "deps": []}
    for dep in doc.get("dependencies", []):
        if dep["ref"] not in by_ref:
            continue
        src = by_ref[dep["ref"]]
        for ref in dep.get("dependsOn", []):
            if ref in by_ref:
                dst = by_ref[ref]
                g.add((component_iri(src["name"], src["version"]), SSC.dependsOn,
                       component_iri(dst["name"], dst["version"])))
                index[src["name"]]["deps"].append(dst["name"])
    for entry in index.values():
        entry["deps"].sort()
    return Observation(graph=g, index=index, kind="federated", collector=f"peer/{peer}",
                       label=f"{root['name']} from {peer}",
                       env={"id": str(site), "label": f"{peer} (peer site)", "type": "Peer", "edge": "received from"})


class Federation:
    def __init__(self, cfg: dict, store, log=print):
        self.cfg, self.store, self.log = cfg, store, log
        self.site = cfg["site"]
        self.state = Path(cfg["state_dir"])
        self.conf = cfg["federation"]
        self.subs_path = self.state / "subscriptions.json"
        self.explicit = set(map(tuple, json.loads(self.subs_path.read_text()))) if self.subs_path.exists() else set()
        self.implicit: set = set()
        self.status: dict[tuple, dict] = {}
        self._ctx = None
        self._ctx_stamp = None
        self._peers: dict[str, dict] = {}
        self.server = None

    # -- peers and TLS -----------------------------------------------------------------------
    def peers(self) -> dict[str, dict]:
        stamp = tuple(sorted((p.name, p.stat().st_mtime_ns) for p in pki.peers_dir(self.state).glob("*.json")))
        if stamp != self._ctx_stamp:
            self._peers = pki.load_peers(self.state)
            self._ctx = None
            self._ctx_stamp = stamp
        return self._peers

    def peer_by_fingerprint(self, fingerprint: str):
        return next((p for p in self.peers().values() if p.get("fingerprint") == fingerprint), None)

    def context(self) -> ssl.SSLContext:
        """Server context. Rebuilt when a peer file is added, so no restart is needed."""
        peers = self.peers()
        if self._ctx is None:
            ident = pki.identity_dir(self.state)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            ctx.load_cert_chain(ident / "tls.crt", ident / "tls.key")
            ctx.verify_mode = ssl.CERT_REQUIRED
            if peers:
                ctx.load_verify_locations(cadata="\n".join(p["tls_cert"] for p in peers.values()))
            self._ctx = ctx
        return self._ctx

    def serve(self):
        host, port = self.conf["listen"]["host"], int(self.conf["listen"]["port"])
        self.server = _Server((host, port), _Handler)
        self.server.fed = self
        threading.Thread(target=self.server.serve_forever, daemon=True, name="federation").start()
        self.log(f"federation listener on https://{host}:{port} (TLS 1.3, peer certificate required)")

    # -- one request -------------------------------------------------------------------------
    def get(self, peer_name: str, path: str, signed: bool = True) -> FetchResult:
        peer = self.peers().get(peer_name)
        if not peer:
            return FetchResult("unknown_peer", f"no peer file for '{peer_name}'; add one with: smg peer add")
        url = urlsplit(peer.get("url") or "")
        if not url.hostname:
            return FetchResult("unknown_peer", f"peer '{peer_name}' has no URL; re-add it with --url")
        ident = pki.identity_dir(self.state)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_verify_locations(cadata=peer["tls_cert"])          # trust only this peer's certificate
        ctx.load_cert_chain(ident / "tls.crt", ident / "tls.key")
        conn = http.client.HTTPSConnection(url.hostname, url.port or 443, context=ctx,
                                           timeout=float(self.conf["timeout"]))
        try:
            conn.request("GET", path)
            response = conn.getresponse()
            body = response.read()
        except ssl.SSLCertVerificationError as err:
            return FetchResult("untrusted", f"peer certificate rejected: {err.verify_message}")
        except (OSError, http.client.HTTPException) as err:
            return FetchResult("unavailable", f"{err.__class__.__name__}: {err}")
        finally:
            conn.close()
        if response.status == 403:
            return FetchResult("denied", _error(body), http=403)
        if response.status == 404:
            return FetchResult("not_found", _error(body), http=404)
        if response.status != 200:
            return FetchResult("error", f"HTTP {response.status}", http=response.status)
        if signed and not pki.verify(peer["signing_key"], body, response.headers.get(SIGNATURE_HEADER, "")):
            return FetchResult("rejected", "signature does not verify under the key pinned for this peer",
                               body=body, http=200)
        try:
            return FetchResult("ok", doc=json.loads(body), body=body, http=200)
        except ValueError:
            return FetchResult("error", "response is not JSON", body=body, http=200)

    def fetch_sbom(self, peer: str, component: str, env: str = "build") -> FetchResult:
        return self.get(peer, f"/federation/v1/components/{component}/sbom?env={env}")

    # -- subscriptions -----------------------------------------------------------------------
    def subscribe(self, peer: str, component: str):
        self.explicit.add((peer, component))
        self.subs_path.write_text(json.dumps(sorted(self.explicit)))

    def unsubscribe(self, peer: str, component: str):
        self.explicit.discard((peer, component))
        self.subs_path.write_text(json.dumps(sorted(self.explicit)))
        self.status.pop((peer, component), None)
        self.store.remove(self.source(peer, component))

    @staticmethod
    def source(peer: str, component: str) -> str:
        return f"peer/{peer}/{component}"

    def resolve(self, peer: str, component: str):
        """Version of a component as last accepted from a peer, or None."""
        entry = self.store.indexes.get(self.source(peer, component), {}).get(component)
        return entry["version"] if entry else None

    def pull(self, peer: str, component: str) -> dict:
        """Query the peer now and, if the answer verifies, put it in the graph."""
        key, source = (peer, component), self.source(peer, component)
        state = self.status.setdefault(key, {"peer": peer, "component": component})
        state["checked"] = now_iso()
        state["_last"] = time.time()
        result = self.fetch_sbom(peer, component)
        previous = state.get("status")
        if result.ok:
            received = now_iso()
            issued = result.doc.get("metadata", {}).get("timestamp")
            events = self.store.replace(source, sbom_to_observation(result.doc, peer, received))
            state.update(status=self._freshness(issued), detail="", issued=issued, received=received,
                         version=result.doc["metadata"]["component"]["version"])
            state["events"] = events
            for event in events:
                self.log(f"change  {source}  {event['text']}")
        else:
            state.update(status=result.status, detail=result.detail, events=[])
            if result.status != previous:              # report a failure once, not on every retry
                self.store.note(source, f"federation_{result.status}", f"{component} from {peer}: {result.detail}")
                self.log(f"federation  {peer}/{component}  {result.status}: {result.detail}")
        if state["status"] != previous and result.ok:
            self.log(f"federation  {peer}/{component}  {state['status']}, version {state['version']}")
        return self.public(state)

    def _freshness(self, issued: str | None) -> str:
        if not issued:
            return "unknown_freshness"
        try:
            age = (datetime.now(timezone.utc) - datetime.fromisoformat(issued.replace("Z", "+00:00"))).total_seconds()
        except ValueError:
            return "unknown_freshness"
        return "stale" if age > float(self.conf["max_age"]) else "fresh"

    @staticmethod
    def public(state: dict) -> dict:
        return {k: v for k, v in state.items() if not k.startswith("_")}

    def refresh_due(self, force: bool = False) -> bool:
        """Re-query every subscription whose timer has run out. True if any graph changed."""
        changed = False
        for peer, component in sorted(self.explicit | self.implicit):
            last = self.status.get((peer, component), {}).get("_last", 0)
            if force or time.time() - last >= float(self.conf["refresh"]):
                changed |= bool(self.pull(peer, component).get("events"))
        return changed

    def report(self) -> list[dict]:
        out = []
        for key in sorted(self.explicit | self.implicit):
            state = dict(self.status.get(key, {"peer": key[0], "component": key[1], "status": "pending"}))
            if state.get("status") == "fresh":
                state["status"] = self._freshness(state.get("issued"))
            out.append(self.public({k: v for k, v in state.items() if k != "events"}))
        return out


def _error(body: bytes) -> str:
    try:
        return json.loads(body).get("error", "")
    except ValueError:
        return ""
