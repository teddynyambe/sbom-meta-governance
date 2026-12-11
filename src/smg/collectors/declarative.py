"""Declarative collector: runs an adapter definition (see smg.adapters and docs/ADAPTERS.md).

The definition lists, per environment, the files or command outputs to read and how to find
each component's name, version and dependencies in them. This module does the reading; it
holds no knowledge of any particular build system.
"""
from __future__ import annotations

import glob
import hashlib
import json
import re
import socket
import subprocess
import time
from pathlib import Path

import yaml
from rdflib.namespace import PROV

from ..model import DATA, SSC, Observation, add_component, add_node, component_iri, new_graph, slug

COMMAND_TIMEOUT = 60      # seconds
COMMAND_EVERY = 60        # seconds between runs of a command when checking for change


def lookup(item, path: str):
    """Follow a dotted path through mappings and lists; None when it leads nowhere."""
    for part in path.split("."):
        if isinstance(item, dict):
            item = item.get(part)
        elif isinstance(item, list) and part.isdigit() and int(part) < len(item):
            item = item[int(part)]
        else:
            return None
    return item


def _field(spec, key, value):
    """First non-empty result among the alternatives: '@key', '@value' or a path in the item."""
    for one in spec if isinstance(spec, list) else [spec]:
        found = key if one == "@key" else value if one == "@value" else lookup(value, str(one))
        if found not in (None, "", [], {}):
            return found
    return None


def _clean(text, pattern):
    """Keep what the pattern's first group (or whole match) captures; None if it does not match."""
    if text is None:
        return None
    text = str(text).strip()
    if not pattern:
        return text or None
    found = re.search(pattern, text)
    if not found:
        return None
    return (found.group(1) if found.groups() else found.group(0)).strip() or None


def _names(found, read) -> list[str]:
    """Dependency names from a mapping (its keys), a list or a delimited string."""
    if isinstance(found, dict):
        parts = list(found)
    elif isinstance(found, list):
        parts = [p.get("name") if isinstance(p, dict) else p for p in found]
    elif found:
        parts = re.split(read.get("depends_split", r"[,\s]+"), str(found))
    else:
        parts = []
    out = []
    for part in parts:
        name = _clean(part, read.get("depends_match"))
        if name and name not in out:
            out.append(name)
    return out


def records(read: dict, text: str) -> list[tuple]:
    """[(name, version, [dependency names])] from one file's or command's content."""
    out = []
    if read["format"] == "lines":
        pattern = re.compile(read["match"])
        for line in text.splitlines():
            found = pattern.search(line)
            if not found:
                continue
            groups = found.groupdict()
            out.append((groups.get("name"), groups.get("version"), _names(groups.get("depends"), read)))
    else:
        doc = json.loads(text) if read["format"] == "json" else yaml.safe_load(text)
        items = lookup(doc, read["each"]) if read.get("each") else [doc]
        pairs = items.items() if isinstance(items, dict) else enumerate(items or [])
        for key, value in pairs:
            deps = []
            for path in read.get("depends") if isinstance(read.get("depends"), list) else [read.get("depends")]:
                if path:
                    deps += [d for d in _names(lookup(value, path), read) if d not in deps]
            out.append((_field(read["name"], key, value), _field(read.get("version", "version"), key, value), deps))
    cleaned = []
    for name, version, deps in out:
        name = _clean(name, read.get("name_match"))
        version = _clean(version, read.get("version_match")) or "unknown"
        if name:
            cleaned.append((name, version, deps))
    return cleaned


class DeclarativeCollector:
    def __init__(self, conf: dict, site: str, resolver=None, definition: dict | None = None):
        self.site = site
        self.defn = definition
        self.adapter = definition["adapter"]
        self.name = conf.get("name") or self.adapter
        self.params = {}
        for key, spec in (definition.get("parameters") or {}).items():
            spec = spec or {}
            value = conf.get(key, spec.get("default"))
            if value is None:
                if spec.get("required"):
                    raise SystemExit(f"Adapter '{self.adapter}' needs '{key}': {spec.get('description', '')}".rstrip(": "))
                value = ""
            self.params[key] = str(Path(str(value)).expanduser()) if str(value).startswith("~") else str(value)
        self._outputs: dict[tuple, tuple] = {}     # command -> (time run, output)

    def _fill(self, text: str) -> str:
        return re.sub(r"\{([a-z_][a-z0-9_]*)\}", lambda m: self.params.get(m.group(1), m.group(0)), text)

    def _files(self, read: dict) -> list[Path]:
        pattern = str(Path(self._fill(read["file"])).expanduser())
        return [Path(p) for p in sorted(glob.glob(pattern, recursive=True))]

    def _run(self, read: dict, max_age: float = 0) -> str | None:
        argv = tuple(self._fill(a) for a in read["command"])
        cached = self._outputs.get(argv)
        if cached and time.time() - cached[0] < max_age:
            return cached[1]
        try:
            done = subprocess.run(argv, capture_output=True, text=True, timeout=COMMAND_TIMEOUT)
            output = done.stdout if done.returncode == 0 else None
        except (OSError, subprocess.SubprocessError):
            output = None                          # program absent: this environment is not here
        self._outputs[argv] = (time.time(), output)
        return output

    def fingerprint(self) -> str:
        digest = hashlib.sha1()
        for env, body in sorted(self.defn["environments"].items()):
            for read in body["read"]:
                if "file" in read:
                    for path in self._files(read):
                        stat = path.stat()
                        digest.update(f"{path}:{stat.st_mtime_ns}:{stat.st_size};".encode())
                else:
                    digest.update((self._run(read, max_age=read.get("every", COMMAND_EVERY)) or "absent").encode())
        return digest.hexdigest()

    def _records(self, env: str) -> list[tuple]:
        out = []
        for read in self.defn["environments"][env]["read"]:
            if "file" in read:
                texts = [p.read_text(errors="replace") for p in self._files(read)]
            else:
                output = self._run(read, max_age=read.get("every", COMMAND_EVERY))
                texts = [output] if output is not None else []
            for text in texts:
                out += records(read, text)
        return out

    def collect(self) -> dict[str, Observation]:
        out = {}
        for env in self.defn["environments"]:
            found = self._records(env)
            if not found:
                continue
            g = new_graph()
            if env == "build":
                node = add_node(g, DATA[f"build_{slug(self.site)}_{slug(self.name)}"], SSC.Build,
                                f"{self.name} build environment ({self.site})")
                shown = {"id": str(node), "label": f"{self.name} build", "type": "Build", "edge": "generated by"}
            else:
                host = socket.gethostname().split(".")[0]
                node = add_node(g, DATA[f"device_{slug(host)}"], SSC.TargetDevice, f"{host} (this host)")
                shown = {"id": str(node), "label": f"{host} (this host)", "type": "TargetDevice", "edge": "runs on"}
            index = {}
            for name, version, deps in found:              # the first version seen names the component
                index.setdefault(name, {"version": version, "deps": sorted(deps)})
            for name, version, deps in found:
                comp = add_component(g, name, version)
                g.add((comp, PROV.wasGeneratedBy, node) if env == "build" else (comp, SSC.runsOn, node))
                for dep in deps:
                    if dep in index:
                        g.add((comp, SSC.dependsOn, component_iri(dep, index[dep]["version"])))
            out[f"{self.name}/{env}"] = Observation(
                graph=g, index=index, kind=env, collector=self.name,
                label=f"{self.name} {env} environment ({self.adapter})", env=shown)
        return out

    def wanted(self):
        return []
