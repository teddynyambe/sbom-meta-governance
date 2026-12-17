"""Local HTTP API of the daemon, bound to localhost. The `smg` commands and UI plug-ins use it.

Plug-ins are Python packages that expose an entry point in the group "smg.plugins". The entry
point is called with the App and may add routes or static directories:

    def register(app):
        app.add_static("/ui", Path(__file__).parent / "static")
"""
from __future__ import annotations

import json
import mimetypes
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import metadata
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from . import __version__
from .model import component_iri

MAX_NODES = 400
MAX_VULN_NODES = 3        # vulnerabilities drawn as nodes for one component, worst first


def graph_view(store, focus: str = "", depth: int = 1, offers: list | None = None,
               declined: bool = False) -> dict:
    """Nodes and edges for display: either the neighbourhood of one component or an overview.

    offers: versions peers build that this site has not adopted (Federation.offers()). They are
            drawn beside the version in use and never become the target of a local dependency.
    declined: also draw offers this site declined. By default a declined offer, and what only
            it brought into the graph (its dependencies, its vulnerability reports), is left
            out of the picture. The facts and the decision stay in the graph and in `smg offers`.
    """
    offers = offers or []
    with store.lock:
        hidden = set() if declined else {f"offer/{o['peer']}/{o['component']}" for o in offers if o["declined"]}
        indexes = {s: index for s, index in store.indexes.items() if s not in hidden}
        meta = store.meta
        order = sorted(indexes, key=lambda s: {"build": 0, "operating": 1, "federated": 2, "offer": 3}[meta[s]["kind"]])

        def holder(name, prefer):
            """Source whose description of `name` an edge from `prefer` should point at."""
            if name in indexes[prefer]:
                return prefer
            federated = [s for s in order if meta[s]["kind"] == "federated" and name in indexes[s]]
            others = [s for s in order if meta[s]["kind"] != "offer" and name in indexes[s]]
            return (federated or others or [None])[0]

        total = len({(n, e["version"]) for s in order for n, e in indexes[s].items()})
        selected: set = set()                               # (source, name)
        if focus:
            names = {n for s in order for n in indexes[s] if n == focus} or \
                    {n for s in order for n in indexes[s] if focus in n}
            frontier = {(s, n) for s in order for n in names if n in indexes[s]}
            selected |= frontier
            for _ in range(max(0, depth)):
                step = set()
                for source, name in frontier:
                    for dep in indexes[source][name]["deps"]:
                        target = holder(dep, source)
                        if target:
                            step.add((target, dep))
                frontier = step - selected
                selected |= frontier
            dependents = [(s, n) for s in order for n, e in indexes[s].items() if names & set(e["deps"])]
            selected |= set(dependents[:40])
        elif total <= 60:
            selected = {(s, n) for s in order for n in indexes[s]}
        else:
            # Overview of a large graph: what drifted, what changed lately, small local build
            # environments, and each component requested from a peer, with direct dependencies.
            interesting = {d["component"] for d in store.drift()}
            interesting |= {e["component"] for e in list(store.recent)[-60:] if e.get("component")}
            for s in order:
                if meta[s]["kind"] in ("federated", "offer"):
                    interesting.add(s.rsplit("/", 1)[-1])
                elif len(indexes[s]) <= 50:
                    interesting |= set(indexes[s])
            for s in order:
                for n in interesting & set(indexes[s]):
                    selected.add((s, n))
                    for dep in indexes[s][n]["deps"][:12]:
                        target = holder(dep, s)
                        if target:
                            selected.add((target, dep))

        truncated = len(selected) > MAX_NODES * 2
        if truncated:
            selected = set(sorted(selected)[:MAX_NODES * 2])

        drifted = {d["component"] for d in store.drift()}
        nodes, edges, seen_edges = {}, [], set()
        per_source: dict = {}
        for source, _ in selected:
            per_source[source] = per_source.get(source, 0) + 1

        def attach(source, name):
            """Whether to draw the membership edge to the environment node. Colour already shows
            membership, so in a crowded view only the components that matter get the edge."""
            if meta[source]["kind"] in ("federated", "offer"):
                return name == source.rsplit("/", 1)[-1]      # the component that was asked for
            return per_source[source] <= 30 or name == focus or name in drifted

        def edge(a, b, kind):
            if (a, b, kind) not in seen_edges:
                seen_edges.add((a, b, kind))
                edges.append({"from": a, "to": b, "type": kind})

        for source, name in sorted(selected):
            entry = indexes[source][name]
            iri = str(component_iri(name, entry["version"]))
            node = nodes.setdefault(iri, {"id": iri, "label": f"{name} {entry['version']}", "name": name,
                                          "version": entry["version"], "type": "SoftwareComponent",
                                          "kinds": [], "sources": [], "drift": name in drifted,
                                          "vulns": []})
            for vuln in entry.get("vulns", []):
                if vuln["id"] not in {v["id"] for v in node["vulns"]}:
                    node["vulns"].append({k: vuln.get(k) for k in ("id", "severity", "score")})
            for other in order:                        # every environment holding this exact version
                if indexes[other].get(name, {}).get("version") == entry["version"]:
                    if meta[other]["kind"] not in node["kinds"]:
                        node["kinds"].append(meta[other]["kind"])
                    if other not in node["sources"]:
                        node["sources"].append(other)
            env = meta[source].get("env") or {}
            if env:
                nodes.setdefault(env["id"], {"id": env["id"], "label": env["label"], "type": env["type"],
                                             "kinds": [meta[source]["kind"]], "sources": [source]})
                if attach(source, name):
                    edge(iri, env["id"], env["edge"])
            for extra in (meta[source].get("extra") or {}).get("nodes", []):
                nodes.setdefault(extra["id"], {**extra, "kinds": [meta[source]["kind"]], "sources": [source]})
            for extra in (meta[source].get("extra") or {}).get("edges", []):
                edge(extra["from"], extra["to"], extra["type"])
            for dep in entry["deps"]:
                target = holder(dep, source)
                if target is None:                          # declared but not yet described by anyone
                    missing = f"unresolved:{dep}"
                    nodes.setdefault(missing, {"id": missing, "label": f"{dep} (unresolved)", "name": dep,
                                               "type": "Unresolved", "kinds": [], "sources": []})
                    edge(iri, missing, "depends on")
                elif (target, dep) in selected:
                    edge(iri, str(component_iri(dep, indexes[target][dep]["version"])), "depends on")
        # An offered version hangs off whatever uses the adopted one, as a branch not taken.
        for offer in offers:
            offered = str(component_iri(offer["component"], offer["offered"]))
            if offered not in nodes:
                continue
            nodes[offered]["offer"] = {"peer": offer["peer"], "in_use": offer["in_use"],
                                       "declined": bool(offer["declined"])}
            users = [str(component_iri(n, indexes[s][n]["version"])) for s, n in sorted(selected)
                     if meta[s]["kind"] == "build" and offer["component"] in indexes[s][n]["deps"]]
            in_use = str(component_iri(offer["component"], offer["in_use"])) if offer["in_use"] else None
            for user in users or ([in_use] if in_use in nodes else []):
                edge(user, offered, "declined" if offer["declined"] else "available, not adopted")
        # Vulnerability reports, drawn as the ontology holds them. A component is never linked
        # to a vulnerability directly: a ComponentVulnerabilityMatch stands between them and
        # carries how the match was made and its exploitability (VEX) status.
        reported = {n["id"]: n for n in nodes.values() if n.get("vulns")}
        if reported:
            rows = store.query("""SELECT DISTINCT ?match ?component ?vuln ?id ?method ?status WHERE {
                ?match a ssc:ComponentVulnerabilityMatch ; ssc:matchesComponent ?component ;
                       ssc:matchesVulnerability ?vuln .
                ?vuln rdfs:label ?id .
                OPTIONAL { ?match ssc:matchMethod ?method }
                OPTIONAL { ?match ssc:hasVEXStatus ?vex . ?vex ssc:vexStatus ?status } }""")["rows"]
            for match, component, vuln, cve, method, status in sorted(rows, key=lambda r: str(r)):
                node = reported.get(component)
                known = {v["id"]: v for v in (node or {}).get("vulns", [])}
                shown = [v["id"] for v in sorted(known.values(), key=lambda v: -float(v.get("score") or 0))]
                if node is None or cve not in shown[:MAX_VULN_NODES]:
                    continue                    # the badge on the component still counts the rest
                node["vuln_nodes"] = True
                nodes.setdefault(vuln, {"id": vuln, "label": cve, "type": "Vulnerability", "cve": cve,
                                        "severity": known[cve].get("severity"), "score": known[cve].get("score"),
                                        "kinds": [], "sources": []})
                nodes.setdefault(match, {"id": match, "label": "match", "type": "ComponentVulnerabilityMatch",
                                         "cve": cve, "component": node["label"],
                                         "method": _words(method), "vex_status": _words(status),
                                         "kinds": [], "sources": []})
                edge(match, component, "matchesComponent")
                edge(match, vuln, "matchesVulnerability")
        return {"nodes": list(nodes.values()), "edges": edges, "total_components": total,
                "truncated": truncated, "focus": focus}


def _words(iri: str | None) -> str:
    """ssc#NormalizedNameVersion -> 'normalized name version'."""
    if not iri:
        return ""
    local = iri.rsplit("#", 1)[-1].rsplit("/", 1)[-1]
    return re.sub(r"(?<=[a-z])(?=[A-Z])", " ", local).lower()


def component_detail(store, name: str) -> dict:
    with store.lock:
        held = [{"source": s, "kind": store.meta[s]["kind"], "label": store.meta[s]["label"],
                 "version": e["version"], "depends_on": e["deps"], "vulnerabilities": e.get("vulns", [])}
                for s, e in store.lookup(name)]
        dependents = sorted({n for s in store.indexes for n, e in store.indexes[s].items() if name in e["deps"]})
        return {"name": name, "held": held, "dependents": dependents}


class App:
    def __init__(self, daemon):
        self.daemon = daemon
        self.routes: dict[tuple, callable] = {}
        self.statics: list[tuple[str, Path]] = []
        self.plugins: list[str] = []
        self._core_routes()
        self._load_plugins()

    def route(self, method: str, path: str, fn):
        self.routes[(method, path)] = fn

    def add_static(self, prefix: str, directory):
        self.statics.append((prefix.rstrip("/"), Path(directory)))

    def _load_plugins(self):
        eps = metadata.entry_points()
        group = eps.select(group="smg.plugins") if hasattr(eps, "select") else eps.get("smg.plugins", [])
        for ep in group:
            try:
                ep.load()(self)
                self.plugins.append(ep.name)
            except Exception as err:                         # a broken plug-in must not stop the daemon
                self.daemon.log(f"plug-in '{ep.name}' failed to load: {err}")

    def _core_routes(self):
        d = self.daemon
        store = d.store
        self.route("GET", "/api/status", lambda q, b: {
            "site": d.cfg["site"], "version": __version__, "seq": store.seq, "sources": store.counts(),
            "collectors": [c.name for c in d.collectors], "drift": len(store.drift()),
            "federation": d.federation.report(), "offers": d.federation.offers(),
            "vulnerabilities": len(store.vulnerabilities()), "peers": sorted(d.federation.peers()),
            "plugins": self.plugins, "started": d.started})
        self.route("GET", "/api/changes", lambda q, b: store.changes(int(q.get("since", 0)), int(q.get("limit", 200))))
        self.route("GET", "/api/drift", lambda q, b: store.drift())
        self.route("GET", "/api/graph", lambda q, b: graph_view(store, q.get("focus", ""), int(q.get("depth", 1)),
                                                                d.federation.offers(),
                                                                q.get("declined", "") in ("1", "true")))
        self.route("GET", "/api/offers", lambda q, b: d.federation.offers())
        self.route("GET", "/api/vulnerabilities", lambda q, b: store.vulnerabilities(q.get("component", "")))
        self.route("POST", "/api/federation/adopt", lambda q, b: self._decide(b, adopt=True))
        self.route("POST", "/api/federation/decline", lambda q, b: self._decide(b, adopt=False))
        self.route("GET", "/api/component", lambda q, b: component_detail(store, q.get("name", "")))
        self.route("GET", "/api/components", lambda q, b: sorted(
            {n for s in store.indexes for n in store.indexes[s] if q.get("q", "") in n})[:int(q.get("limit", 50))])
        self.route("GET", "/api/export", lambda q, b: (200, "text/turtle", store.export(q.get("source")).encode()))
        self.route("POST", "/api/sparql", lambda q, b: store.query(b.decode()))
        self.route("GET", "/api/federation", lambda q, b: d.federation.report())
        self.route("POST", "/api/federation/pull", self._pull)
        self.route("POST", "/api/federation/drop", self._drop)

    def _pull(self, q, body):
        req = json.loads(body or b"{}")
        self.daemon.federation.subscribe(req["peer"], req["component"])
        return self.daemon.federation.pull(req["peer"], req["component"])

    def _decide(self, body, adopt: bool):
        req = json.loads(body or b"{}")
        fed = self.daemon.federation
        if adopt:
            return fed.adopt(req["component"], req.get("peer"))
        return fed.decline(req["component"], req.get("peer"), req.get("reason", ""))

    def _drop(self, q, body):
        req = json.loads(body or b"{}")
        self.daemon.federation.unsubscribe(req["peer"], req["component"])
        return {"dropped": True}

    def serve(self):
        app = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def send(self, status, ctype, body):
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)

            def handle_any(self, method):
                url = urlsplit(self.path)
                query = {k: v[0] for k, v in parse_qs(url.query).items()}
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                fn = app.routes.get((method, url.path))
                if fn:
                    try:
                        result = fn(query, body)
                    except Exception as err:
                        return self.send(400, "application/json", json.dumps({"error": str(err)}).encode())
                    if isinstance(result, tuple):
                        return self.send(*result)
                    return self.send(200, "application/json", json.dumps(result).encode())
                if method == "GET":
                    for prefix, directory in app.statics:
                        if url.path == prefix:
                            self.send_response(302)
                            self.send_header("Location", prefix + "/")
                            self.send_header("Content-Length", "0")
                            return self.end_headers()
                        if url.path.startswith(prefix + "/"):
                            rel = url.path[len(prefix) + 1:] or "index.html"
                            target = (directory / rel).resolve()
                            if directory.resolve() in target.parents and target.is_file():
                                ctype = mimetypes.guess_type(target.name)[0] or "application/octet-stream"
                                return self.send(200, ctype, target.read_bytes())
                self.send(404, "application/json", b'{"error": "not found"}')

            def do_GET(self):
                self.handle_any("GET")

            def do_POST(self):
                self.handle_any("POST")

        host, port = self.daemon.cfg["api"]["host"], int(self.daemon.cfg["api"]["port"])
        server = ThreadingHTTPServer((host, port), Handler)
        server.daemon_threads = True
        threading.Thread(target=server.serve_forever, daemon=True, name="api").start()
        self.daemon.log(f"local API on http://{host}:{port}"
                        + (f" (plug-ins: {', '.join(self.plugins)})" if self.plugins else ""))
        return server
