"""Collectors watch one build environment and report what it contains.

A collector implements:
    name                      short identifier, unique on the site
    fingerprint() -> str      cheap; changes whenever a re-collection is needed
    collect() -> {source: Observation}
    wanted() -> [(peer, component)]   evidence it needs from other sites (optional)

Three ways to support a build system, simplest first:

  1. an adapter definition (a YAML file, see smg.adapters and docs/ADAPTERS.md): no code;
  2. a chain of adapters, when one build environment is made of several build systems;
  3. a module here, registered in TYPES, when the facts cannot be read declaratively (Yocto).
"""
from __future__ import annotations

from .. import adapters
from .chain import ChainCollector
from .declarative import DeclarativeCollector
from .manifest import ManifestCollector
from .yocto import YoctoCollector

TYPES = {"yocto": YoctoCollector, "manifest": ManifestCollector}


def _one(conf: dict, site: str, resolver, search):
    kind = conf.get("adapter") or conf.get("type")
    if kind in TYPES:
        return TYPES[kind](conf, site, resolver)
    definition = adapters.find(kind, search) if kind else None
    if definition is None:
        known = ", ".join(a["name"] for a in adapters.available(search))
        raise SystemExit(f"Unknown adapter '{kind}'. Available here: {known}. "
                         f"Others may be in the store: smg adapter list --store")
    return DeclarativeCollector(conf, site, resolver, definition)


def build(conf: dict, site: str, resolver=None, search=None):
    """One collector from one entry under `collectors:` in the configuration.

    {adapter: npm, dir: ~/app}                       one adapter
    {name: app, chain: [{adapter: ...}, ...]}        several adapters, one build environment
    """
    search = search if search is not None else [adapters.bundled_dir()]
    if conf.get("chain"):
        name = conf.get("name")
        if not name:
            raise SystemExit("A collector with a 'chain' needs a 'name' (the build environment's name).")
        return ChainCollector(name, [_one({**member, "name": name}, site, resolver, search) for member in conf["chain"]])
    return _one(conf, site, resolver, search)
