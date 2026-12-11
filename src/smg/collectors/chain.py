"""Chain collector: several adapters describing one build environment.

A project is rarely one build system. A firmware image may be assembled by make from Node.js
and Python parts on top of operating-system packages. Each adapter in a chain reports the part
it understands, and the chain presents them as one build environment and one operating
environment:

  - components from every adapter are merged into the same source;
  - a dependency that one adapter knows only by name (for example a manifest that says
    "depends on openssl") is linked to the version another adapter in the chain found.

When two adapters report the same component name, the adapter listed first names its version.
"""
from __future__ import annotations

from rdflib import Graph

from ..model import SSC, Observation, component_iri


class ChainCollector:
    def __init__(self, name: str, members: list):
        self.name = name
        self.members = members

    def fingerprint(self) -> str:
        return "|".join(m.fingerprint() for m in self.members)

    def busy(self) -> bool:
        return any(getattr(m, "busy", lambda: False)() for m in self.members)

    def wanted(self):
        return [w for m in self.members for w in m.wanted()]

    def collect(self) -> dict[str, Observation]:
        merged: dict[str, Observation] = {}
        for member in self.members:
            for source, obs in member.collect().items():
                if source not in merged:
                    graph = Graph()
                    for prefix, namespace in obs.graph.namespaces():
                        graph.bind(prefix, namespace)
                    for triple in obs.graph:
                        graph.add(triple)
                    merged[source] = Observation(
                        graph=graph, index={k: dict(v) for k, v in obs.index.items()}, kind=obs.kind,
                        label=f"{self.name} {obs.kind} environment", collector=self.name, env=obs.env,
                        extra={k: list(v) for k, v in (obs.extra or {}).items()})
                    continue
                into = merged[source]
                for triple in obs.graph:
                    into.graph.add(triple)
                for name, entry in obs.index.items():
                    if name in into.index:
                        known = into.index[name]
                        known["deps"] = sorted(set(known.get("deps", [])) | set(entry.get("deps", [])))
                        if "vulns" in entry and "vulns" not in known:
                            known["vulns"] = entry["vulns"]
                    else:
                        into.index[name] = dict(entry)
                for key, items in (obs.extra or {}).items():
                    into.extra.setdefault(key, []).extend(items)
        for obs in merged.values():                  # link names across adapters
            for name, entry in obs.index.items():
                for dep in entry.get("deps", []):
                    if dep in obs.index and dep != name:
                        obs.graph.add((component_iri(name, entry["version"]), SSC.dependsOn,
                                       component_iri(dep, obs.index[dep]["version"])))
        return merged
