"""Yocto / OpenEmbedded collector.

Build environment      <build>/tmp*/pkgdata/<machine>/runtime-reverse/*
    One file per binary package, rewritten by bitbake whenever a recipe is (re)packaged. It
    holds the recipe (PN), version (PKGV) and runtime dependencies (RDEPENDS). `bitbake bash`
    alone updates it, so a version change is visible without rebuilding the image.

Operating environment  <build>/deploy*/images/<machine>/<image>.rootfs.manifest
    The packages actually installed in the last image that was built, which is what runs on
    the target. It only changes when the image itself is rebuilt.

Keeping the two apart is what exposes drift: a package rebuilt at a new version while the
deployed image still carries the old one.
"""
from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path

from rdflib.namespace import PROV

from ..model import (DATA, SSC, Observation, add_component, add_node, component_iri, iso, new_graph,
                     slug, timestamp)

DEFAULT_EXCLUDE = r"(-dbg|-dev|-doc|-src|-staticdev|-ptest)$|-locale-|^locale-base-"


def _names(value: str) -> list[str]:
    """'glibc (>= 2.39) ncurses-libtinfo' -> ['glibc', 'ncurses-libtinfo']"""
    return [t for t in re.sub(r"\([^)]*\)", " ", value).split() if not t.startswith("/")]


def parse_pkgdata(path: str) -> dict:
    fields = {}
    with open(path, encoding="utf-8", errors="replace") as handle:
        for line in handle:
            key, sep, value = line.partition(": ")
            if sep:
                fields[key] = value.strip()
    rdepends = next((v for k, v in fields.items() if k.startswith("RDEPENDS:")), "")
    rprovides = next((v for k, v in fields.items() if k.startswith("RPROVIDES:")), "")
    return {"recipe": fields.get("PN", ""), "version": fields.get("PKGV") or fields.get("PV", ""),
            "rdepends": _names(rdepends), "rprovides": _names(rprovides)}


def parse_manifest(path: Path):
    for line in path.read_text().splitlines():
        parts = line.split()
        if len(parts) >= 3 and not line.startswith("#"):
            # "1:2.78.6-r0" -> "2.78.6": drop the epoch and the recipe revision, as pkgdata's PKGV does
            yield parts[0], re.sub(r"-r\d+(\.\d+)*$", "", re.sub(r"^\d+:", "", parts[2]))


class YoctoCollector:
    def __init__(self, conf: dict, site: str, resolver=None):
        self.site = site
        self.name = conf.get("name", "yocto")
        self.build_dir = Path(conf["build_dir"]).expanduser()
        self.machine = conf.get("machine", "")
        self.image = conf.get("image", "")
        self.exclude = re.compile(conf.get("exclude", DEFAULT_EXCLUDE))
        self.pkgdata = self._find_pkgdata(conf.get("pkgdata_dir"))
        self.manifest_conf = conf.get("image_manifest")
        self._cache: dict[str, tuple] = {}       # package -> (signature, parsed, original name)
        self._entries: list = []

    # -- locating the build outputs ----------------------------------------------------------
    def _find_pkgdata(self, explicit):
        if explicit:
            return Path(explicit).expanduser()
        found = sorted(self.build_dir.glob(f"tmp*/pkgdata/{self.machine or '*'}/runtime-reverse"))
        if not found:
            raise SystemExit(f"No pkgdata found under {self.build_dir}/tmp*/pkgdata. Has bitbake run here?")
        if not self.machine:
            self.machine = found[0].parent.name
        return found[0].parent

    def _manifest(self):
        """The current image manifest: the un-timestamped link bitbake repoints on each image build."""
        if self.manifest_conf:
            return Path(self.manifest_conf).expanduser()
        pattern = f"{self.image or '*'}.rootfs.manifest"
        found = [p for base in ("deploy*", "tmp*/deploy")
                 for p in self.build_dir.glob(f"{base}/images/{self.machine}/{pattern}")
                 if not re.search(r"-\d{14}\.", p.name)]
        return sorted(found)[0] if found else None

    # -- change detection --------------------------------------------------------------------
    def fingerprint(self) -> str:
        entries = []
        with os.scandir(self.pkgdata / "runtime-reverse") as scan:
            for entry in scan:
                try:
                    st = os.stat(entry.path)             # follows the link into runtime/
                except OSError:
                    continue                             # being rewritten by bitbake right now
                entries.append((entry.name, st.st_mtime_ns, st.st_size))
        entries.sort()
        self._entries = entries
        digest = hashlib.sha1(repr(entries).encode())
        manifest = self._manifest()
        if manifest and manifest.exists():
            st = manifest.stat()
            digest.update(f"{manifest.resolve()}:{st.st_mtime_ns}:{st.st_size}".encode())
        return digest.hexdigest()

    # -- collection --------------------------------------------------------------------------
    def collect(self) -> dict[str, Observation]:
        if not self._entries:
            self.fingerprint()
        manifest = self._manifest()
        deployed = dict(parse_manifest(manifest)) if manifest and manifest.exists() else {}

        packages, original, newest = {}, {}, 0
        reverse = self.pkgdata / "runtime-reverse"
        for name, mtime_ns, size in self._entries:
            cached = self._cache.get(name)
            if not cached or cached[0] != (mtime_ns, size):
                path = str(reverse / name)
                try:
                    cached = ((mtime_ns, size), parse_pkgdata(path), os.path.basename(os.path.realpath(path)))
                except OSError:
                    continue
                self._cache[name] = cached
            packages[name] = cached[1]
            original[cached[2]] = name               # recipe-time name -> final package name
            newest = max(newest, mtime_ns)
        for gone in set(self._cache) - set(packages):
            del self._cache[gone]

        keep = {n for n in packages if n in deployed or not self.exclude.search(n)}
        provides = {}
        for name in keep:
            for alias in packages[name]["rprovides"]:
                provides.setdefault(alias, name)

        def resolve(dep):
            target = original.get(dep) or provides.get(dep) or (dep if dep in packages else None)
            return target if target in keep else None

        # Build environment: what the workspace produces now.
        g = new_graph()
        build_node = add_node(g, DATA[f"build_{slug(self.site)}_{slug(self.name)}"], SSC.Build,
                              f"{self.name} build environment ({self.site})")
        if newest:
            g.add((build_node, SSC.hasTimestamp, timestamp(iso(newest / 1e9))))
        index = {}
        for name in sorted(keep):
            pkg = packages[name]
            deps = sorted({d for d in map(resolve, pkg["rdepends"]) if d and d != name})
            index[name] = {"version": pkg["version"], "deps": deps}
            comp = add_component(g, name, pkg["version"])
            g.add((comp, PROV.wasGeneratedBy, build_node))
        for name, entry in index.items():
            comp = component_iri(name, entry["version"])
            for dep in entry["deps"]:
                g.add((comp, SSC.dependsOn, component_iri(dep, index[dep]["version"])))
        out = {f"{self.name}/build": Observation(
            graph=g, index=index, kind="build", collector=self.name,
            label=f"{self.name} build environment",
            env={"id": str(build_node), "label": f"{self.name} build", "type": "Build", "edge": "generated by"})}

        # Operating environment: what the last built image carries onto the target.
        if deployed:
            g2 = new_graph()
            stamp = re.search(r"-(\d{14})\.", manifest.resolve().name)
            image_name = manifest.name.replace(".rootfs.manifest", "")
            image = add_node(g2, DATA[f"image_{slug(image_name)}"], SSC.FirmwareImage, image_name)
            image_build = add_node(g2, DATA[f"build_{slug(image_name)}_{stamp.group(1) if stamp else 'current'}"],
                                   SSC.Build, f"{image_name} image build")
            built_at = (f"{stamp.group(1)[:4]}-{stamp.group(1)[4:6]}-{stamp.group(1)[6:8]}T{stamp.group(1)[8:10]}:"
                        f"{stamp.group(1)[10:12]}:{stamp.group(1)[12:14]}Z") if stamp else iso(manifest.stat().st_mtime)
            g2.add((image_build, SSC.hasTimestamp, timestamp(built_at)))
            device = add_node(g2, DATA[f"device_{slug(self.machine)}"], SSC.TargetDevice, f"{self.machine} target")
            g2.add((image, SSC.producedBy, image_build))
            g2.add((image, SSC.deployedOn, device))
            # The manifest lists what is installed, not why: dependency edges are build knowledge
            # and stay with the build environment (the two share a node when versions match).
            index2 = {}
            for name, version in sorted(deployed.items()):
                index2[name] = {"version": version, "deps": []}
                g2.add((add_component(g2, name, version), SSC.includedIn, image))
            out[f"{self.name}/operating"] = Observation(
                graph=g2, index=index2, kind="operating", collector=self.name,
                label=f"{image_name} image on {self.machine}",
                env={"id": str(image), "label": image_name, "type": "FirmwareImage", "edge": "included in"},
                extra={"nodes": [{"id": str(device), "label": f"{self.machine} target", "type": "TargetDevice"}],
                       "edges": [{"from": str(image), "to": str(device), "type": "deployed on"}]})
        return out

    def busy(self) -> bool:
        """True while a bitbake server is running in this build directory."""
        return (self.build_dir / "bitbake.sock").exists()

    def wanted(self):
        return []
