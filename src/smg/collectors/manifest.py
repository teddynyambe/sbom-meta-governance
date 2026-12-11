"""Manifest collector: for any build system that can be described by a small YAML file.

The project keeps an `sbom-manifest.yaml` next to its build files:

    component:
      name: yocto-hello
      version_file: VERSION          # or  version: "1.0.0"
    artifacts: [build/yocto-hello]    # what the build produces
    installed:                       # optional: where `make install` puts it
      path: ~/.local/bin/yocto-hello
      version_file: ~/.local/share/yocto-hello/VERSION
    dependencies:
      - name: bash
        from: daily-server           # held by another site: resolved by federated query
      - name: libfoo
        version: "1.2.0"             # declared locally

Build environment: the component at the version in the working tree, once its artifact is built.
Operating environment: the version installed on this host.
"""
from __future__ import annotations

import hashlib
import socket
from pathlib import Path

import yaml
from rdflib import Literal
from rdflib.namespace import PROV

from ..model import (DATA, SSC, Observation, add_component, add_node, component_iri, iso, new_graph,
                     slug, timestamp)


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class ManifestCollector:
    def __init__(self, conf: dict, site: str, resolver=None):
        self.site = site
        self.path = Path(conf["manifest"]).expanduser().resolve()
        self.root = self.path.parent
        self.name = conf.get("name") or self.root.name
        self.resolver = resolver or (lambda peer, name: None)

    def _read(self) -> dict:
        return yaml.safe_load(self.path.read_text()) or {}

    def _file(self, value: str) -> Path:
        path = Path(value).expanduser()
        return path if path.is_absolute() else self.root / path

    def _version(self, block: dict) -> str | None:
        if block.get("version") is not None:
            return str(block["version"])
        if block.get("version_file"):
            path = self._file(block["version_file"])
            return path.read_text().strip() if path.exists() else None
        return None

    def _resolved(self, manifest: dict) -> list[tuple]:
        """[(name, version or None, peer or None)] with federated versions filled in when known."""
        out = []
        for dep in manifest.get("dependencies") or []:
            peer = dep.get("from")
            version = str(dep["version"]) if dep.get("version") is not None else None
            if peer and version is None:
                version = self.resolver(peer, dep["name"])
            out.append((dep["name"], version, peer))
        return out

    def fingerprint(self) -> str:
        if not self.path.exists():
            return "missing"
        manifest = self._read()
        watched = [self.path]
        watched += [self._file(a) for a in manifest.get("artifacts") or []]
        for block in (manifest.get("component") or {}, manifest.get("installed") or {}):
            watched += [self._file(block[k]) for k in ("version_file", "path") if block.get(k)]
        digest = hashlib.sha1()
        for path in watched:
            digest.update(f"{path}:{path.stat().st_mtime_ns if path.exists() else 'absent'};".encode())
        digest.update(repr(self._resolved(manifest)).encode())     # re-collect when a peer answers
        return digest.hexdigest()

    def collect(self) -> dict[str, Observation]:
        if not self.path.exists():
            return {}
        manifest = self._read()
        component = manifest.get("component") or {}
        name = component.get("name", self.name)
        version = self._version(component) or "unknown"
        deps = self._resolved(manifest)

        g = new_graph()
        build_node = add_node(g, DATA[f"build_{slug(self.site)}_{slug(self.name)}"], SSC.Build,
                              f"{self.name} build environment ({self.site})")
        comp = add_component(g, name, version)
        g.add((comp, PROV.wasGeneratedBy, build_node))
        artifacts = [self._file(a) for a in manifest.get("artifacts") or []]
        built = [a for a in artifacts if a.exists()]
        if built:
            g.add((build_node, SSC.hasTimestamp, timestamp(iso(max(a.stat().st_mtime for a in built)))))
            g.add((comp, SSC.hasHash, Literal(_sha256(built[0]))))
            g.add((comp, SSC.hashAlgorithm, Literal("SHA-256")))
        index = {name: {"version": version, "deps": sorted(d[0] for d in deps)}}
        for dep_name, dep_version, peer in deps:
            if dep_version is None:
                continue                              # not yet answered by the peer
            target = component_iri(dep_name, dep_version)
            g.add((comp, SSC.dependsOn, target))
            if not peer:                              # declared here, so described here
                add_component(g, dep_name, dep_version)
                index[dep_name] = {"version": dep_version, "deps": []}
        out = {f"{self.name}/build": Observation(
            graph=g, index=index, kind="build", collector=self.name,
            label=f"{self.name} build environment",
            env={"id": str(build_node), "label": f"{self.name} build", "type": "Build", "edge": "generated by"})}

        installed = manifest.get("installed") or {}
        installed_version = self._version(installed) if installed else None
        if installed_version and (not installed.get("path") or self._file(installed["path"]).exists()):
            host = socket.gethostname().split(".")[0]
            g2 = new_graph()
            device = add_node(g2, DATA[f"device_{slug(host)}"], SSC.TargetDevice, f"{host} (this host)")
            g2.add((add_component(g2, name, installed_version), SSC.runsOn, device))
            out[f"{self.name}/operating"] = Observation(
                graph=g2, index={name: {"version": installed_version, "deps": []}},
                kind="operating", collector=self.name, label=f"{name} installed on {host}",
                env={"id": str(device), "label": f"{host} (this host)", "type": "TargetDevice", "edge": "runs on"})
        return out

    def wanted(self):
        if not self.path.exists():
            return []
        return [(d["from"], d["name"]) for d in self._read().get("dependencies") or [] if d.get("from")]
