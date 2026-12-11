"""Vocabulary and the small set of helpers every collector uses to write facts.

Schema terms come from the SSC ontology (ssc:). Instances live in one data namespace on every
site, and a component's IRI is derived from its name and version only. Two sites that observe
the same component therefore name it identically, which is what lets a federated answer join
the local graph without a mapping step.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone

from rdflib import Graph, Literal, Namespace, RDF, URIRef, XSD
from rdflib.namespace import DCTERMS, PROV, RDFS

SSC = Namespace("http://systemscyber.colostate.edu/ssc#")
DATA = Namespace("http://systemscyber.colostate.edu/ssc/data#")
SOURCE = Namespace("http://systemscyber.colostate.edu/ssc/source/")   # named graph per source


def slug(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9]+", "_", str(text)).strip("_")


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def iso(timestamp: float) -> str:
    return datetime.fromtimestamp(timestamp, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def new_graph() -> Graph:
    g = Graph()
    g.bind("ssc", SSC)
    g.bind("", DATA)
    g.bind("prov", PROV)
    g.bind("dcterms", DCTERMS)
    return g


def component_iri(name: str, version: str) -> URIRef:
    return DATA[f"pkg_{slug(name)}_{slug(version)}"]


def add_component(g: Graph, name: str, version: str) -> URIRef:
    comp = component_iri(name, version)
    g.add((comp, RDF.type, SSC.SoftwareComponent))
    g.add((comp, RDFS.label, Literal(f"{name} {version}")))
    g.add((comp, DCTERMS.title, Literal(name)))
    g.add((comp, SSC.hasVersion, Literal(version)))        # plain literal = xsd:string in RDF 1.1
    g.add((comp, SSC.identifiedByPurl, Literal(f"pkg:generic/{name}@{version}", datatype=XSD.anyURI)))
    return comp


def severity_of(score: float) -> str:
    """CVSS v3 qualitative band for a base score."""
    return ("critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4
            else "low" if score > 0 else "none")


SEVERITY_ORDER = ["none", "low", "medium", "high", "critical"]
_SEVERITY = {"critical": SSC.Critical, "high": SSC.High, "medium": SSC.Medium, "low": SSC.Low,
             "none": SSC.SeverityNone}


def worst(vulns: list[dict]) -> dict | None:
    return max(vulns, key=lambda v: (float(v.get("score") or 0), v["id"])) if vulns else None


def vuln_text(vuln: dict) -> str:
    return f"{vuln['id']} ({vuln.get('severity', 'unknown')} {vuln.get('score', '')})".replace(" )", ")")


def add_vulnerability(g: Graph, comp: URIRef, name: str, version: str, vuln: dict) -> URIRef:
    """Record that a vulnerability report names this component at this version.

    The link is never a direct edge: it is a ComponentVulnerabilityMatch, which carries how the
    match was made and its exploitability status. A report that nobody has analysed yet is
    "under investigation", not "affected".
    """
    node = DATA[f"vuln_{slug(vuln['id'])}"]
    g.add((node, RDF.type, SSC.Vulnerability))
    g.add((node, RDFS.label, Literal(vuln["id"])))
    g.add((node, DCTERMS.identifier, Literal(vuln["id"])))
    if vuln.get("severity") in _SEVERITY:
        g.add((node, SSC.hasSeverity, _SEVERITY[vuln["severity"]]))
    if vuln.get("score"):
        g.add((node, SSC.hasCvssScore, Literal(str(vuln["score"]), datatype=XSD.decimal)))
    if vuln.get("summary"):
        g.add((node, RDFS.comment, Literal(vuln["summary"])))
    if vuln.get("url"):
        g.add((node, RDFS.seeAlso, URIRef(vuln["url"])))
    key = f"{slug(name)}_{slug(version)}_{slug(vuln['id'])}"
    match = DATA[f"match_{key}"]
    g.add((match, RDF.type, SSC.ComponentVulnerabilityMatch))
    g.add((match, RDFS.label, Literal(f"{vuln['id']} reported for {name} {version}")))
    g.add((match, SSC.matchesComponent, comp))
    g.add((match, SSC.matchesVulnerability, node))
    g.add((match, SSC.matchMethod, SSC.NormalizedNameVersion))
    vex = DATA[f"vex_{key}"]
    g.add((vex, RDF.type, SSC.VEXStatement))
    g.add((vex, SSC.vexStatus, SSC.UnderInvestigation))
    g.add((match, SSC.hasVEXStatus, vex))
    return match


def add_node(g: Graph, iri: URIRef, rdf_type: URIRef, label: str) -> URIRef:
    g.add((iri, RDF.type, rdf_type))
    g.add((iri, RDFS.label, Literal(label)))
    return iri


def timestamp(value: str) -> Literal:
    return Literal(value, datatype=XSD.dateTime)


@dataclass
class Observation:
    """What one collector saw in one environment at one moment.

    graph  the RDF facts for this source (replaces the source's previous facts)
    index  {component name: {"version": str, "deps": [names], "vulns": [...]}}, used to report
           what changed. "vulns" is present only when the source knows about vulnerabilities.
    kind   "build" (what the build environment currently produces),
           "operating" (what is deployed or installed),
           "federated" (received from a peer and in use here), or
           "offer" (a version a peer now builds that this site has not adopted)
    env    the node components of this source attach to, for display:
           {"id": iri, "label": str, "type": str, "edge": str}
    extra  further display nodes and edges: {"nodes": [...], "edges": [...]}
    """
    graph: Graph
    index: dict
    kind: str
    label: str
    collector: str
    env: dict = field(default_factory=dict)
    extra: dict = field(default_factory=dict)

    def meta(self) -> dict:
        return {"kind": self.kind, "label": self.label, "collector": self.collector,
                "env": self.env, "extra": self.extra}
