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
    index  {component name: {"version": str, "deps": [names]}}, used to report what changed
    kind   "build" (what the build environment currently produces),
           "operating" (what is deployed or installed), or "federated" (received from a peer)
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
