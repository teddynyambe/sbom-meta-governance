"""Adapter definitions: build systems described in a file instead of in code.

An adapter definition is a YAML file that says where one kind of build system keeps its facts
and how to read components out of them. Definitions are looked up by name in:

    1. the site's own directory  (<directory of config.yaml>/adapters/), filled by
       `smg adapter install`
    2. the definitions bundled with this package (this directory)

The same files, published in a git repository, are the adapter store. Format: docs/ADAPTERS.md.
"""
from __future__ import annotations

import hashlib
import re
import ssl
import urllib.error
import urllib.request
from importlib import resources
from pathlib import Path

import yaml

DEFAULT_STORE = "https://raw.githubusercontent.com/teddynyambe/sbom-meta-governance/main/src/smg/adapters"
BUILT_IN = {
    "yocto": "Yocto / OpenEmbedded build: package data, image contents and cve-check reports (built in)",
    "manifest": "Any project that declares itself in an sbom-manifest.yaml (built in)",
}
NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}$")
FORMATS = ("json", "yaml", "lines")
ENVIRONMENTS = ("build", "operating")


class AdapterError(Exception):
    pass


def bundled_dir() -> Path:
    return Path(str(resources.files("smg").joinpath("adapters")))


def user_dir(cfg: dict) -> Path:
    return Path(cfg["path"]).parent / "adapters"


def dirs(cfg: dict) -> list[Path]:
    # A configuration built in memory has no file, so no directory of its own definitions.
    return ([user_dir(cfg)] if cfg.get("path") else []) + [bundled_dir()]


def validate(defn) -> list[str]:
    """Every problem with a definition, in words an adapter author can act on."""
    if not isinstance(defn, dict):
        return ["the file is not a YAML mapping"]
    problems = []
    name = defn.get("adapter")
    if not isinstance(name, str) or not NAME.match(name):
        problems.append("'adapter' must be a name of lower-case letters, digits and '-'")
    elif name in BUILT_IN:
        problems.append(f"'{name}' is the name of a built-in adapter")
    if not defn.get("description"):
        problems.append("'description' is missing")
    params = defn.get("parameters") or {}
    if not isinstance(params, dict):
        problems.append("'parameters' must be a mapping of name -> {description, default, required}")
        params = {}
    envs = defn.get("environments")
    if not isinstance(envs, dict) or not envs:
        return problems + ["'environments' must have a 'build' and/or an 'operating' section"]
    for env, body in envs.items():
        if env not in ENVIRONMENTS:
            problems.append(f"unknown environment '{env}' (use build or operating)")
            continue
        reads = (body or {}).get("read")
        if not isinstance(reads, list) or not reads:
            problems.append(f"{env}: 'read' must be a list with at least one entry")
            continue
        for i, read in enumerate(reads, 1):
            where = f"{env}.read[{i}]"
            if not isinstance(read, dict):
                problems.append(f"{where}: must be a mapping")
                continue
            if ("file" in read) == ("command" in read):
                problems.append(f"{where}: give exactly one of 'file' or 'command'")
            if "command" in read and not (isinstance(read["command"], list) and read["command"]
                                          and all(isinstance(a, str) for a in read["command"])):
                problems.append(f"{where}: 'command' must be a list of strings (program and arguments, no shell)")
            fmt = read.get("format")
            if fmt not in FORMATS:
                problems.append(f"{where}: 'format' must be one of {', '.join(FORMATS)}")
            elif fmt == "lines":
                try:
                    groups = re.compile(read.get("match", "")).groupindex
                except re.error as err:
                    problems.append(f"{where}: 'match' is not a valid regular expression: {err}")
                else:
                    if "name" not in groups:
                        problems.append(f"{where}: 'match' needs a named group (?P<name>...)")
            elif not read.get("name"):
                problems.append(f"{where}: 'name' is missing (a path inside each item, or @key)")
            for key in ("name_match", "version_match", "depends_match", "depends_split"):
                if key in read:
                    try:
                        re.compile(read[key])
                    except re.error as err:
                        problems.append(f"{where}: '{key}' is not a valid regular expression: {err}")
            texts = [read.get("file", "")] + (read["command"] if isinstance(read.get("command"), list) else [])
            for text in texts:
                for used in re.findall(r"\{([a-z_][a-z0-9_]*)\}", str(text)):
                    if used not in params:
                        problems.append(f"{where}: uses {{{used}}}, which is not declared under 'parameters'")
    return problems


def parse(text: str) -> dict:
    try:
        defn = yaml.safe_load(text)
    except yaml.YAMLError as err:
        raise AdapterError(f"not valid YAML: {err}")
    problems = validate(defn)
    if problems:
        raise AdapterError("; ".join(problems))
    return defn


def commands(defn: dict) -> list[list[str]]:
    """Programs this adapter runs on the machine that uses it."""
    return [read["command"] for body in defn["environments"].values() for read in body["read"] if "command" in read]


def find(name: str, search: list[Path]) -> dict | None:
    for directory in search:
        path = Path(directory) / f"{name}.yaml"
        if path.exists():
            try:
                return parse(path.read_text())
            except AdapterError as err:
                raise SystemExit(f"Adapter definition {path} is not usable: {err}")
    return None


def available(search: list[Path]) -> list[dict]:
    """Every adapter this site can use, the site's own definitions shadowing bundled ones."""
    out = {name: {"name": name, "description": text, "origin": "built in", "commands": []}
           for name, text in BUILT_IN.items()}
    for directory, origin in zip(reversed(search), ("bundled", "installed")):
        for path in sorted(Path(directory).glob("*.yaml")):
            if path.name == "index.yaml":
                continue
            try:
                defn = parse(path.read_text())
            except AdapterError as err:
                out[path.stem] = {"name": path.stem, "description": f"NOT USABLE: {err}", "origin": origin, "commands": []}
                continue
            out[defn["adapter"]] = {"name": defn["adapter"], "description": defn["description"], "origin": origin,
                                    "commands": commands(defn), "environments": sorted(defn["environments"])}
    return sorted(out.values(), key=lambda a: a["name"])


def make_index(directory: Path) -> dict:
    """The store's index.yaml, from the definitions next to it."""
    entries = {}
    for path in sorted(Path(directory).glob("*.yaml")):
        if path.name == "index.yaml":
            continue
        defn = parse(path.read_text())
        entries[defn["adapter"]] = {"description": defn["description"],
                                    "environments": sorted(defn["environments"]),
                                    "runs_commands": bool(commands(defn)),
                                    "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
    return {"adapters": entries}


def _tls() -> ssl.SSLContext:
    """Certificate checking as usual; on a Python without its own CA bundle, use the system's."""
    context = ssl.create_default_context()
    if not context.get_ca_certs():
        for bundle in ("/etc/ssl/cert.pem", "/etc/ssl/certs/ca-certificates.crt"):
            if Path(bundle).exists():
                context.load_verify_locations(bundle)
                break
    return context


def fetch(store: str, name: str) -> str:
    """One file from a store: an https URL or a local directory."""
    if re.match(r"^https?://", store):
        url = f"{store.rstrip('/')}/{name}"
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "smg"}), timeout=20,
                                        context=_tls()) as r:
                return r.read().decode()
        except urllib.error.HTTPError as err:
            raise AdapterError(f"{url}: HTTP {err.code}")
        except (urllib.error.URLError, OSError) as err:
            raise AdapterError(f"{url}: {getattr(err, 'reason', err)}")
    path = Path(store).expanduser() / name
    if not path.exists():
        raise AdapterError(f"{path} does not exist")
    return path.read_text()


def install(text: str, cfg: dict, allow_commands: bool = False) -> tuple[dict, Path]:
    """Validate a definition and place it in the site's adapter directory."""
    defn = parse(text)
    runs = commands(defn)
    if runs and not allow_commands:
        listing = "\n".join("    " + " ".join(c) for c in runs)
        raise AdapterError(f"adapter '{defn['adapter']}' runs these programs on this machine:\n{listing}\n"
                           "Read the definition, then install it with --allow-commands if you accept that.")
    target = user_dir(cfg)
    target.mkdir(parents=True, exist_ok=True)
    path = target / f"{defn['adapter']}.yaml"
    path.write_text(text)
    return defn, path
