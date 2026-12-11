"""The knowledge graph: one named graph per source, a persisted copy, and a change log.

A source is one environment seen by one collector (for example "yocto/build") or one piece of
evidence received from a peer. Replacing a source's facts produces change events by comparing
the component index before and after, so the log says what changed in terms a person reads:
"bash 5.2.21 -> 5.2.37", not a list of triples.
"""
from __future__ import annotations

import json
import threading
from collections import deque
from importlib import resources
from pathlib import Path

from rdflib import Dataset, Graph
from rdflib.namespace import DCTERMS, PROV, RDFS

from .model import DATA, SOURCE, SSC, Observation, now_iso, slug, vuln_text


def diff_index(old: dict, new: dict) -> list[dict]:
    events = []
    for name in sorted(new.keys() - old.keys()):
        events.append({"kind": "component_added", "component": name, "version": new[name]["version"]})
    for name in sorted(old.keys() - new.keys()):
        events.append({"kind": "component_removed", "component": name, "version": old[name]["version"]})
    for name in sorted(new.keys() & old.keys()):
        before, after = old[name], new[name]
        if before["version"] != after["version"]:
            events.append({"kind": "version_changed", "component": name,
                           "from": before["version"], "to": after["version"]})
        if "vulns" in before and "vulns" in after:       # both observations knew about vulnerabilities
            was, now = {v["id"]: v for v in before["vulns"]}, {v["id"]: v for v in after["vulns"]}
            for vid in sorted(now.keys() - was.keys()):
                events.append({"kind": "vulnerability_reported", "component": name,
                               "version": after["version"], "vulnerability": now[vid]})
            for vid in sorted(was.keys() - now.keys()):
                events.append({"kind": "vulnerability_cleared", "component": name,
                               "version": after["version"], "vulnerability": was[vid]})
        added = sorted(set(after["deps"]) - set(before["deps"]))
        removed = sorted(set(before["deps"]) - set(after["deps"]))
        for dep in added:
            events.append({"kind": "dependency_added", "component": name, "dependency": dep})
        for dep in removed:
            events.append({"kind": "dependency_removed", "component": name, "dependency": dep})
    return events


def describe(event: dict) -> str:
    kind, comp = event["kind"], event.get("component", "")
    if kind == "version_changed":
        return f"{comp} {event['from']} -> {event['to']}"
    if kind == "component_added":
        return f"+ {comp} {event['version']}"
    if kind == "component_removed":
        return f"- {comp} {event['version']}"
    if kind == "dependency_added":
        return f"{comp} now depends on {event['dependency']}"
    if kind == "dependency_removed":
        return f"{comp} no longer depends on {event['dependency']}"
    if kind == "vulnerability_reported":
        return f"{comp} {event['version']}: vulnerability {vuln_text(event['vulnerability'])}"
    if kind == "vulnerability_cleared":
        return f"{comp} {event['version']}: {event['vulnerability']['id']} no longer reported"
    if kind == "snapshot":
        return f"first observation: {event['components']} components"
    return event.get("detail", kind)


class Store:
    def __init__(self, state_dir: Path):
        self.dir = Path(state_dir)
        (self.dir / "graphs").mkdir(parents=True, exist_ok=True)
        self.lock = threading.RLock()
        self.dataset = Dataset(default_union=True)
        self.dataset.bind("ssc", SSC)
        self.dataset.bind("", DATA)
        self.indexes: dict[str, dict] = {}
        self.meta: dict[str, dict] = {}
        self.recent: deque = deque(maxlen=1000)
        self.seq = 0
        self.log_path = self.dir / "changes.jsonl"
        self._load_ontology()
        self._load_state()

    # -- startup -----------------------------------------------------------------------------
    def _load_ontology(self):
        text = resources.files("smg").joinpath("ontology/ssc.ttl").read_text()
        self.dataset.graph(SOURCE["ontology"]).parse(data=text, format="turtle")

    def _load_state(self):
        """Reload what was known before a restart, so changes made while the daemon was down
        are still reported and evidence from an unreachable peer stays available."""
        for path in sorted((self.dir / "graphs").glob("*.json")):
            saved = json.loads(path.read_text())
            source = saved["source"]
            self.indexes[source] = saved["index"]
            self.meta[source] = saved["meta"]
            ttl = path.with_suffix(".ttl")
            if ttl.exists():
                self.dataset.graph(SOURCE[slug(source)]).parse(str(ttl), format="turtle")
        if self.log_path.exists():
            for line in self.log_path.read_text().splitlines()[-1000:]:
                try:
                    event = json.loads(line)
                except ValueError:
                    continue
                self.recent.append(event)
                self.seq = max(self.seq, event.get("seq", 0))

    # -- writes ------------------------------------------------------------------------------
    def replace(self, source: str, obs: Observation, quiet: bool = False) -> list[dict]:
        """Replace one source's facts and return the change events this caused.

        quiet: record no events (the caller reports the change in its own words).
        """
        with self.lock:
            first = source not in self.indexes
            if quiet:
                events = []
            elif first:
                events = [{"kind": "snapshot", "components": len(obs.index)}]
            else:
                events = diff_index(self.indexes[source], obs.index)
            graph = self.dataset.graph(SOURCE[slug(source)])
            graph.remove((None, None, None))
            for triple in obs.graph:
                graph.add(triple)
            self.indexes[source] = obs.index
            self.meta[source] = obs.meta()
            self._persist(source, obs.graph)
            return self._record(source, obs.kind, events)

    def remove(self, source: str, quiet: bool = False):
        with self.lock:
            if source not in self.indexes:
                return
            if not quiet:
                self._record(source, self.meta[source]["kind"],
                             [{"kind": "source_removed", "detail": "environment no longer present"}])
            self.dataset.graph(SOURCE[slug(source)]).remove((None, None, None))
            self.indexes.pop(source)
            self.meta.pop(source)
            for suffix in (".json", ".ttl"):
                (self.dir / "graphs" / (slug(source) + suffix)).unlink(missing_ok=True)

    @staticmethod
    def source_iri(source: str):
        return SOURCE[slug(source)]

    def note(self, source: str, kind: str, detail: str, **fields):
        """Record an event that is not a component difference (for example a rejected response)."""
        with self.lock:
            return self._record(source, self.meta.get(source, {}).get("kind", "federated"),
                                [{"kind": kind, "detail": detail, **fields}])

    def vulnerabilities(self, component: str = "") -> list[dict]:
        """Every vulnerability report in the graph, worst first."""
        with self.lock:
            rows = [{"component": name, "version": entry["version"], "source": source,
                     "kind": self.meta[source]["kind"], **vuln}
                    for source, index in self.indexes.items() for name, entry in index.items()
                    if not component or name == component for vuln in entry.get("vulns", [])]
        return sorted(rows, key=lambda r: (-float(r.get("score") or 0), r["component"], r["id"], r["source"]))

    def _persist(self, source: str, graph: Graph):
        base = self.dir / "graphs" / slug(source)
        graph.serialize(destination=str(base.with_suffix(".ttl")), format="turtle")
        base.with_suffix(".json").write_text(json.dumps(
            {"source": source, "meta": self.meta[source], "index": self.indexes[source]}))

    def _record(self, source: str, source_kind: str, events: list[dict]) -> list[dict]:
        stamped = []
        with self.log_path.open("a") as log:
            for event in events:
                self.seq += 1
                event = {"seq": self.seq, "time": now_iso(), "source": source,
                         "source_kind": source_kind, **event}
                event["text"] = describe(event)
                log.write(json.dumps(event) + "\n")
                self.recent.append(event)
                stamped.append(event)
        return stamped

    # -- reads -------------------------------------------------------------------------------
    def changes(self, since: int = 0, limit: int = 200) -> list[dict]:
        with self.lock:
            return [e for e in self.recent if e["seq"] > since][-limit:]

    def sources(self, kinds: tuple = ()) -> list[str]:
        return [s for s, m in self.meta.items() if not kinds or m["kind"] in kinds]

    def lookup(self, name: str, kinds: tuple = ()) -> list[tuple[str, dict]]:
        """Every (source, index entry) that holds a component of this name."""
        return [(s, self.indexes[s][name]) for s in self.sources(kinds) if name in self.indexes[s]]

    def drift(self) -> list[dict]:
        """Components whose built version differs from the deployed or installed version."""
        out = []
        with self.lock:
            by_collector: dict[str, dict] = {}
            for source, meta in self.meta.items():
                if meta["kind"] in ("build", "operating"):
                    by_collector.setdefault(meta["collector"], {})[meta["kind"]] = source
            for collector, pair in sorted(by_collector.items()):
                if len(pair) < 2:
                    continue
                build, operating = self.indexes[pair["build"]], self.indexes[pair["operating"]]
                for name in sorted(build.keys() & operating.keys()):
                    if build[name]["version"] != operating[name]["version"]:
                        out.append({"collector": collector, "component": name,
                                    "build": build[name]["version"],
                                    "operating": operating[name]["version"]})
        return out

    def query(self, sparql: str) -> dict:
        with self.lock:
            result = self.dataset.query(sparql, initNs={"ssc": SSC, "": DATA, "dcterms": DCTERMS, "prov": PROV,
                                                        "rdfs": RDFS})
            if result.type == "ASK":
                return {"type": "ASK", "boolean": bool(result.askAnswer)}
            if result.type in ("CONSTRUCT", "DESCRIBE"):
                return {"type": result.type, "turtle": result.graph.serialize(format="turtle")}
            columns = [str(v) for v in result.vars]
            rows = [[None if cell is None else str(cell) for cell in row] for row in result]
            return {"type": "SELECT", "columns": columns, "rows": rows}

    def export(self, source: str | None = None) -> str:
        with self.lock:
            out = Graph()
            out.bind("ssc", SSC)
            out.bind("", DATA)
            graphs = ([self.dataset.graph(SOURCE[slug(source)])] if source else
                      [self.dataset.graph(SOURCE[slug(s)]) for s in self.indexes])
            for graph in graphs:
                for triple in graph:
                    out.add(triple)
            return out.serialize(format="turtle")

    def counts(self) -> dict:
        with self.lock:
            return {s: {"kind": self.meta[s]["kind"], "label": self.meta[s]["label"],
                        "components": len(self.indexes[s]),
                        "triples": len(self.dataset.graph(SOURCE[slug(s)]))}
                    for s in sorted(self.indexes)}
