"""Collectors watch one build environment and report what it contains.

A collector implements:
    name                      short identifier, unique on the site
    fingerprint() -> str      cheap; changes whenever a re-collection is needed
    collect() -> {source: Observation}
    wanted() -> [(peer, component)]   evidence it needs from other sites (optional)

To support another build system, add a module here and register its class in TYPES.
"""
from __future__ import annotations

from .manifest import ManifestCollector
from .yocto import YoctoCollector

TYPES = {"yocto": YoctoCollector, "manifest": ManifestCollector}


def build(conf: dict, site: str, resolver=None):
    kind = conf.get("type")
    if kind not in TYPES:
        raise SystemExit(f"Unknown collector type '{kind}'. Known types: {', '.join(sorted(TYPES))}")
    return TYPES[kind](conf, site, resolver)
