"""End-to-end tests on throwaway directories: collectors, change detection, drift and federation."""
import json
import os
import socket
import time
from pathlib import Path

import pytest

from smg import config, pki
from smg.collectors.manifest import ManifestCollector
from smg.collectors.yocto import YoctoCollector
from smg.api import graph_view
from smg.daemon import Daemon
from smg.federation import Federation, build_sbom
from smg.store import Store, diff_index


def write_pkg(build: Path, name: str, version: str, rdepends: str = "", rprovides: str = "", final: str = ""):
    runtime = build / "tmp/pkgdata/qemu/runtime"
    reverse = build / "tmp/pkgdata/qemu/runtime-reverse"
    runtime.mkdir(parents=True, exist_ok=True)
    reverse.mkdir(parents=True, exist_ok=True)
    (runtime / name).write_text(f"PN: {name}\nPV: {version}\nPKGV: {version}\n"
                                f"RDEPENDS:{name}: {rdepends}\nRPROVIDES:{name}: {rprovides}\n")
    link = reverse / (final or name)
    if not link.exists():
        link.symlink_to(f"../runtime/{name}")


def write_cve(build: Path, recipe: str, version: str, issues: list):
    """A cve-check report as Yocto writes it: issues = [(id, CVSS v3 score, status)]."""
    directory = build / "tmp/deploy/cve"
    directory.mkdir(parents=True, exist_ok=True)
    (directory / f"{recipe}_cve.json").write_text(json.dumps({"version": "1", "package": [{
        "name": recipe, "layer": "meta", "version": version, "products": [{"product": recipe, "cvesInRecord": "Yes"}],
        "issue": [{"id": i, "summary": f"summary of {i}", "scorev2": "0.0", "scorev3": score, "vector": "LOCAL",
                   "status": status, "link": f"https://nvd.nist.gov/vuln/detail/{i}"} for i, score, status in issues]}]}))


@pytest.fixture
def build(tmp_path):
    b = tmp_path / "build"
    write_pkg(b, "bash", "5.2.21", "base-files update-alternatives-opkg glibc (>= 2.39) ncurses-libtinfo (>= 6.4)")
    write_pkg(b, "base-files", "3.0.14")
    write_pkg(b, "glibc", "2.39", final="libc6")
    write_pkg(b, "ncurses-libtinfo", "6.4", "glibc", final="libtinfo5")
    write_pkg(b, "opkg-utils", "0.6.3", rprovides="update-alternatives-opkg", final="update-alternatives-opkg")
    write_pkg(b, "bash-dbg", "5.2.21")
    write_cve(b, "bash", "5.2.21", [("CVE-2022-3715", "7.8", "Patched")])
    images = b / "deploy/images/qemu"
    images.mkdir(parents=True)
    (images / "core-image-test.rootfs-20260101120000.manifest").write_text(
        "bash armv7 5.2.21-r0\nbase-files qemu 3.0.14-r0\nlibc6 armv7 2.39-r1\nlibtinfo5 armv7 6.4-r0\n")
    (images / "core-image-test.rootfs.manifest").symlink_to("core-image-test.rootfs-20260101120000.manifest")
    return b


def collect(build):
    collector = YoctoCollector({"build_dir": str(build), "name": "test"}, "site")
    collector.fingerprint()
    return collector, collector.collect()


def test_yocto_resolves_renamed_and_provided_dependencies(build):
    _, obs = collect(build)
    index = obs["test/build"].index
    assert index["bash"] == {"version": "5.2.21", "vulns": [],
                             "deps": ["base-files", "libc6", "libtinfo5", "update-alternatives-opkg"]}
    assert "bash-dbg" not in index                        # debug packages are left out by default
    assert obs["test/operating"].index["bash"]["version"] == "5.2.21"


def test_version_bump_is_reported_and_shows_as_drift(build, tmp_path):
    store = Store(tmp_path / "state")
    collector, obs = collect(build)
    for source, o in obs.items():
        assert store.replace(source, o)[0]["kind"] == "snapshot"
    assert store.drift() == []

    time.sleep(0.01)
    write_pkg(build, "bash", "5.2.37", "base-files update-alternatives-opkg glibc ncurses-libtinfo")
    before = collector.fingerprint()
    events = [e for source, o in collector.collect().items() for e in store.replace(source, o)]
    assert [e["text"] for e in events] == ["bash 5.2.21 -> 5.2.37"]
    assert store.drift() == [{"collector": "test", "component": "bash", "build": "5.2.37", "operating": "5.2.21"}]
    assert collector.fingerprint() == before              # nothing else changed

    rows = store.query("SELECT ?v WHERE { ?c <http://purl.org/dc/terms/title> 'bash' ; ssc:hasVersion ?v ; "
                       "<http://www.w3.org/ns/prov#wasGeneratedBy> ?b } ")["rows"]
    assert rows == [["5.2.37"]]

    # The change log and the index survive a restart.
    again = Store(tmp_path / "state")
    assert again.seq == store.seq and again.indexes["test/build"]["bash"]["version"] == "5.2.37"


def test_diff_index_reports_dependency_changes():
    old = {"a": {"version": "1", "deps": ["b"]}, "b": {"version": "1", "deps": []}}
    new = {"a": {"version": "1", "deps": ["c"]}, "c": {"version": "2", "deps": []}}
    kinds = sorted(e["kind"] for e in diff_index(old, new))
    assert kinds == ["component_added", "component_removed", "dependency_added", "dependency_removed"]


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def site(tmp_path, name, collectors):
    cfg = json.loads(json.dumps(config.DEFAULTS))
    cfg.update(site=name, state_dir=str(tmp_path / name), collectors=collectors, interval=0.1)
    cfg["federation"]["listen"] = {"host": "127.0.0.1", "port": free_port()}
    cfg["federation"]["public_url"] = f"https://localhost:{cfg['federation']['listen']['port']}"
    cfg["federation"]["refresh"] = 0
    state = config.state_dir(cfg)
    pki.create_identity(state, name, [])
    return cfg, state


def test_federated_sbom_is_verified_linked_and_refreshed(build, tmp_path):
    prod_cfg, prod_state = site(tmp_path, "producer", [{"type": "yocto", "build_dir": str(build), "name": "test"}])
    project = tmp_path / "project"
    project.mkdir()
    (project / "VERSION").write_text("1.0.0\n")
    (project / "sbom-manifest.yaml").write_text(
        "component: {name: hello, version_file: VERSION}\ndependencies:\n  - {name: bash, from: producer}\n")
    cons_cfg, cons_state = site(tmp_path, "consumer", [{"type": "manifest", "manifest": str(project / "sbom-manifest.yaml")}])

    # Exchange peer files: the consumer may ask for SBOMs, nothing else.
    pki.add_peer(cons_state, pki.own_peer_file(prod_state, "producer", prod_cfg["federation"]["public_url"]), ["sbom"])
    pki.add_peer(prod_state, pki.own_peer_file(cons_state, "consumer", ""), ["sbom"])

    producer = Daemon(prod_cfg)
    producer.tick()
    producer.federation.serve()
    consumer = Daemon(cons_cfg)
    try:
        consumer.tick()
        assert consumer.store.indexes["project/build"]["hello"]["deps"] == ["bash"]
        assert consumer.federation.implicit == {("producer", "bash")}
        assert consumer.federation.refresh_due()
        assert consumer.federation.resolve("producer", "bash") == "5.2.21"
        consumer.tick(); consumer.tick()                   # manifest re-collects once the answer settled
        ask = ("ASK { ?h <http://purl.org/dc/terms/title> 'hello' ; ssc:dependsOn ?b . "
               "?b ssc:hasVersion '5.2.21' ; ssc:dependsOn ?libc . ?libc <http://purl.org/dc/terms/title> 'libc6' }")
        assert consumer.store.query(ask)["boolean"]         # local component joined to the peer's closure

        # The producer moves to a version with an unpatched vulnerability. The consumer learns of
        # it on the next refresh, but keeps using what it adopted.
        write_pkg(build, "bash", "5.1", "base-files glibc ncurses-libtinfo")
        write_cve(build, "bash", "5.1", [("CVE-2022-3715", "7.8", "Unpatched"), ("CVE-2019-18276", "7.8", "Patched")])
        producer.tick(); producer.tick()
        assert [v["id"] for v in producer.store.indexes["test/build"]["bash"]["vulns"]] == ["CVE-2022-3715"]
        assert "bash 5.1: vulnerability CVE-2022-3715 (high 7.8)" in [e["text"] for e in producer.store.changes()]
        consumer.federation.refresh_due()
        consumer.tick(); consumer.tick()
        fed = consumer.federation
        assert fed.resolve("producer", "bash") == "5.2.21"
        offer, = fed.offers()
        assert (offer["in_use"], offer["offered"], offer["declined"]) == ("5.2.21", "5.1", None)
        assert [(v["id"], v["severity"]) for v in offer["vulnerabilities"]] == [("CVE-2022-3715", "high")]
        text = consumer.store.changes()[-1]["text"]
        assert text.startswith("producer now builds bash 5.1; in use here: 5.2.21 (not adopted)") and "CVE-2022-3715" in text
        uses = "ASK { ?h <http://purl.org/dc/terms/title> 'hello' ; ssc:dependsOn ?b . ?b <http://purl.org/dc/terms/title> 'bash' ; ssc:hasVersion '%s' }"
        assert consumer.store.query(uses % "5.2.21")["boolean"] and not consumer.store.query(uses % "5.1")["boolean"]
        assert consumer.store.query(                         # the report is in the graph, reified
            "ASK { ?m a ssc:ComponentVulnerabilityMatch ; ssc:matchesComponent ?b ; ssc:matchesVulnerability ?v ; "
            "ssc:hasVEXStatus/ssc:vexStatus ssc:UnderInvestigation . ?b ssc:hasVersion '5.1' . "
            "?v ssc:hasSeverity ssc:High ; rdfs:label 'CVE-2022-3715' }")["boolean"]
        view = graph_view(consumer.store, offers=fed.offers())
        label = {n["id"]: n["label"] for n in view["nodes"]}
        assert ("hello 1.0.0", "bash 5.1", "available, not adopted") in {(label[e["from"]], label[e["to"]], e["type"]) for e in view["edges"]}
        assert ("hello 1.0.0", "bash 5.2.21", "depends on") in {(label[e["from"]], label[e["to"]], e["type"]) for e in view["edges"]}
        assert next(n for n in view["nodes"] if n["label"] == "bash 5.1")["vulns"][0]["id"] == "CVE-2022-3715"

        # Declining is recorded and changes nothing else; the offer stays.
        fed.decline("bash", reason="CVE-2022-3715 is unpatched")
        fed.refresh_due(force=True)
        assert fed.offers()[0]["declined"]["reason"] == "CVE-2022-3715 is unpatched"
        assert fed.resolve("producer", "bash") == "5.2.21"
        view = graph_view(consumer.store, offers=fed.offers())                 # a declined offer is not drawn...
        assert "bash 5.1" not in {n["label"] for n in view["nodes"]} and "bash 5.2.21" in {n["label"] for n in view["nodes"]}
        assert not any("CVE-2022-3715" in str(n.get("label")) for n in view["nodes"])
        shown = graph_view(consumer.store, offers=fed.offers(), declined=True)    # ...unless asked for
        assert any(e["type"] == "declined" for e in shown["edges"]) and "bash 5.1" in {n["label"] for n in shown["nodes"]}

        # Adopting is the consumer's act: only now do its dependents point at the new version.
        fed.adopt("bash")
        assert fed.resolve("producer", "bash") == "5.1" and fed.offers() == []
        consumer.tick(); consumer.tick()
        fed.refresh_due(force=True)
        assert consumer.store.query(uses % "5.1")["boolean"] and not consumer.store.query(uses % "5.2.21")["boolean"]
        assert Federation(cons_cfg, consumer.store, log=lambda m: None).adopted["producer/bash"]["version"] == "5.1"

        # Access control: no scope for build details.
        assert consumer.federation.get("producer", "/federation/v1/build-details").status == "denied"

        # A response signed by anyone but the pinned key is rejected and not ingested.
        peer_file = pki.peers_dir(cons_state) / "producer.json"
        record = json.loads(peer_file.read_text())
        other = tmp_path / "other"
        pki.create_identity(other, "other", [])
        record["signing_key"] = (pki.identity_dir(other) / "signing.pub").read_text()
        peer_file.write_text(json.dumps(record))
        os.utime(peer_file, ns=(time.time_ns(), time.time_ns() + 10**9))
        assert consumer.federation.fetch_sbom("producer", "bash").status == "rejected"
        assert consumer.federation.pull("producer", "bash")["status"] == "rejected"
        assert consumer.federation.resolve("producer", "bash") == "5.1"      # last accepted answer is kept

        # A site without a peer file cannot connect at all.
        stranger_cfg, stranger_state = site(tmp_path, "stranger", [])
        pki.add_peer(stranger_state, pki.own_peer_file(prod_state, "producer", prod_cfg["federation"]["public_url"]), ["sbom"])
        result = Federation(stranger_cfg, store=None, log=lambda m: None).fetch_sbom("producer", "bash")
        assert result.status == "unavailable"
    finally:
        producer.federation.server.shutdown()


def test_sbom_document_shape(build, tmp_path):
    store = Store(tmp_path / "state")
    _, obs = collect(build)
    for source, o in obs.items():
        store.replace(source, o)
    doc = build_sbom(store, "site", "bash")
    assert doc["bomFormat"] == "CycloneDX" and doc["metadata"]["component"]["name"] == "bash"
    assert {c["name"] for c in doc["components"]} == {"base-files", "libc6", "libtinfo5", "update-alternatives-opkg"}
    assert all(isinstance(ref, str) for dep in doc["dependencies"] for ref in dep["dependsOn"])
    assert build_sbom(store, "site", "no-such-component") is None


def test_manifest_operating_environment(tmp_path):
    project = tmp_path / "p"
    project.mkdir()
    (project / "VERSION").write_text("1.1.0")
    (project / "installed-version").write_text("1.0.0")
    (project / "sbom-manifest.yaml").write_text(
        "component: {name: tool, version_file: VERSION}\ninstalled: {version_file: installed-version}\n"
        "dependencies:\n  - {name: libfoo, version: '1.2'}\n")
    store = Store(tmp_path / "state")
    for source, o in ManifestCollector({"manifest": str(project / "sbom-manifest.yaml")}, "site").collect().items():
        store.replace(source, o)
    assert store.drift() == [{"collector": "p", "component": "tool", "build": "1.1.0", "operating": "1.0.0"}]


def test_environment_that_disappears_leaves_the_graph(tmp_path):
    project = tmp_path / "p"
    project.mkdir()
    (project / "VERSION").write_text("1.0.0")
    (project / "installed-version").write_text("1.0.0")
    (project / "sbom-manifest.yaml").write_text(
        "component: {name: tool, version_file: VERSION}\ninstalled: {version_file: installed-version}\n")
    cfg, _ = site(tmp_path, "solo", [{"type": "manifest", "manifest": str(project / "sbom-manifest.yaml")}])
    daemon = Daemon(cfg)
    daemon.tick()
    assert sorted(daemon.store.indexes) == ["p/build", "p/operating"]
    (project / "installed-version").unlink()               # "make uninstall"
    daemon.tick(); daemon.tick()
    assert sorted(daemon.store.indexes) == ["p/build"]
    assert daemon.store.changes()[-1]["kind"] == "source_removed"


def test_removals_wait_while_the_build_tool_is_running(build, tmp_path):
    cfg, _ = site(tmp_path, "solo", [{"type": "yocto", "build_dir": str(build), "name": "test"}])
    daemon = Daemon(cfg)
    daemon.tick()
    # "bitbake -c clean bash" while the bitbake server is up: the package data disappears...
    (build / "bitbake.sock").write_text("")
    (build / "tmp/pkgdata/qemu/runtime-reverse/bash").unlink()
    daemon.tick(); daemon.tick(); daemon.tick()
    assert "bash" in daemon.store.indexes["test/build"]          # ...but is not recorded as removed
    # ...and comes back at the new version before bitbake exits.
    write_pkg(build, "bash", "5.2.37", "base-files glibc ncurses-libtinfo")
    daemon.tick(); daemon.tick()
    (build / "bitbake.sock").unlink()
    daemon.tick(); daemon.tick()
    texts = [e["text"] for e in daemon.store.changes() if e.get("component") == "bash"]
    assert texts == ["bash 5.2.21 -> 5.2.37", "bash no longer depends on update-alternatives-opkg"]


def test_cve_report_for_another_version_is_ignored(build):
    write_cve(build, "bash", "5.1", [("CVE-2022-3715", "7.8", "Unpatched")])     # the build has 5.2.21
    _, obs = collect(build)
    assert obs["test/build"].index["bash"]["vulns"] == []
    write_cve(build, "bash", "5.2.21", [("CVE-0000-0001", "9.8", "Unpatched"), ("CVE-0000-0002", "5.0", "Ignored")])
    _, obs = collect(build)
    assert [(v["id"], v["severity"]) for v in obs["test/build"].index["bash"]["vulns"]] == [("CVE-0000-0001", "critical")]
    assert "vulns" in obs["test/build"].index["libc6"] and obs["test/build"].index["libc6"]["vulns"] == []


def test_sbom_carries_vulnerabilities(build, tmp_path):
    write_pkg(build, "bash", "5.1", "base-files glibc ncurses-libtinfo")
    write_cve(build, "bash", "5.1", [("CVE-2022-3715", "7.8", "Unpatched")])
    store = Store(tmp_path / "state")
    for source, o in collect(build)[1].items():
        store.replace(source, o)
    doc = build_sbom(store, "site", "bash")
    vuln, = doc["vulnerabilities"]
    assert vuln["id"] == "CVE-2022-3715" and vuln["ratings"][0]["severity"] == "high"
    assert vuln["affects"] == [{"ref": "pkg:generic/bash@5.1"}] and vuln["analysis"]["state"] == "in_triage"
    assert [r["id"] for r in store.vulnerabilities("bash")] == ["CVE-2022-3715"]

    # The viewer draws the report as the ontology holds it: component <- match -> vulnerability,
    # joined by the two properties, never by a direct edge.
    from smg.api import graph_view
    view = graph_view(store, focus="bash")
    kinds = {n["type"]: n for n in view["nodes"]}
    bash = next(n for n in view["nodes"] if n.get("name") == "bash")
    match, cve = kinds["ComponentVulnerabilityMatch"], kinds["Vulnerability"]
    assert cve["label"] == "CVE-2022-3715" and cve["severity"] == "high"
    assert match["vex_status"] == "under investigation" and match["method"] == "normalized name version"
    links = {(e["from"], e["to"], e["type"]) for e in view["edges"]}
    assert (match["id"], bash["id"], "matchesComponent") in links
    assert (match["id"], cve["id"], "matchesVulnerability") in links
    assert not any(e["from"] == bash["id"] and e["to"] == cve["id"] for e in view["edges"])


# -- adapters as definition files, chains and the store --------------------------------------
def test_bundled_adapters_are_valid_and_indexed():
    import yaml
    from smg import adapters
    directory = adapters.bundled_dir()
    names = {a["name"] for a in adapters.available([directory])}
    assert {"yocto", "manifest", "npm", "python-requirements", "dpkg", "cyclonedx"} <= names
    assert yaml.safe_load((directory / "index.yaml").read_text()) == adapters.make_index(directory), \
        "index.yaml is out of date: run python -m smg.adapters"


def test_adapter_definition_problems_are_reported():
    from smg import adapters
    problems = adapters.validate({"adapter": "Bad Name", "environments": {"build": {"read": [
        {"file": "{dir}/x", "command": ["a"], "format": "xml"}, {"file": "x", "format": "lines", "match": "(.+)"}]}}})
    text = " ".join(problems)
    assert "lower-case" in text and "description" in text and "exactly one" in text
    assert "format" in text and "{dir}" in text and "(?P<name>" in text
    assert adapters.validate({"adapter": "yocto", "description": "x",
                              "environments": {"build": {"read": [{"file": "x", "format": "json", "name": "n"}]}}})


def write_node_project(root: Path):
    root.mkdir(parents=True, exist_ok=True)
    (root / "package-lock.json").write_text(json.dumps({"name": "shop", "version": "2.0.0", "lockfileVersion": 3, "packages": {
        "": {"name": "shop", "version": "2.0.0", "dependencies": {"express": "^4"}},
        "node_modules/express": {"version": "4.19.2", "dependencies": {"debug": "2.6.9"}},
        "node_modules/debug": {"version": "2.6.9"},
        "node_modules/express/node_modules/@scope/inner": {"version": "1.0.0"}}}))


def test_declarative_adapter_reads_a_lockfile(tmp_path):
    from smg import collectors
    write_node_project(tmp_path / "shop")
    collector = collectors.build({"adapter": "npm", "dir": str(tmp_path / "shop")}, "site")
    observed = collector.collect()
    index = observed["npm/build"].index
    assert index["shop"] == {"version": "2.0.0", "deps": ["express"]}
    assert index["express"]["deps"] == ["debug"] and index["@scope/inner"]["version"] == "1.0.0"
    store = Store(tmp_path / "state")
    store.replace("npm/build", observed["npm/build"])
    rows = store.query('SELECT ?n WHERE { ?c dcterms:title "shop" ; ssc:dependsOn+ ?d . ?d dcterms:title ?n } ORDER BY ?n')
    assert [r[0] for r in rows["rows"]] == ["debug", "express"]
    before = collector.fingerprint()
    time.sleep(0.01)
    write_node_project(tmp_path / "shop")
    assert collector.fingerprint() != before
    with pytest.raises(SystemExit, match="needs 'dir'"):
        collectors.build({"adapter": "npm"}, "site")
    with pytest.raises(SystemExit, match="Unknown adapter"):
        collectors.build({"adapter": "nope"}, "site")


def test_chain_merges_adapters_into_one_environment_and_links_them(tmp_path):
    """make builds the product, npm and pip supply its parts: one build environment, three adapters."""
    from smg import collectors
    project = tmp_path / "shop"
    write_node_project(project)
    (project / "requirements.txt").write_text("requests==2.32.3\nurllib3==2.2.1\n# comment\nflask>=2\n")
    (project / "VERSION").write_text("7.1\n")
    (project / "sbom-manifest.yaml").write_text(
        "component: {name: shop-appliance, version_file: VERSION}\n"
        "dependencies:\n  - {name: shop}\n  - {name: requests}\n  - {name: bash, from: producer}\n")
    conf = {"name": "appliance", "chain": [
        {"adapter": "manifest", "manifest": str(project / "sbom-manifest.yaml")},
        {"adapter": "npm", "dir": str(project)},
        {"adapter": "python-requirements", "dir": str(project)}]}
    collector = collectors.build(conf, "site")
    assert collector.wanted() == [("producer", "bash")]
    observed = collector.collect()
    assert list(observed) == ["appliance/build"]
    obs = observed["appliance/build"]
    assert obs.collector == "appliance"
    assert {"shop-appliance", "shop", "express", "debug", "requests", "urllib3"} <= set(obs.index)
    assert "flask" not in obs.index                    # not pinned, so no version to record
    store = Store(tmp_path / "state")
    store.replace("appliance/build", obs)
    # The manifest named `shop` and `requests` without versions; the chain found them.
    rows = store.query('SELECT ?n ?v WHERE { ?c dcterms:title "shop-appliance" ; ssc:dependsOn+ ?d . '
                       '?d dcterms:title ?n ; ssc:hasVersion ?v } ORDER BY ?n')
    assert [(r[0], r[1]) for r in rows["rows"]] == [
        ("debug", "2.6.9"), ("express", "4.19.2"), ("requests", "2.32.3"), ("shop", "2.0.0")]
    with pytest.raises(SystemExit, match="needs a 'name'"):
        collectors.build({"chain": conf["chain"]}, "site")


def test_adapter_store_install(tmp_path):
    from smg import adapters
    cfg = {"path": str(tmp_path / "conf" / "config.yaml")}
    store = tmp_path / "store"
    store.mkdir()
    (store / "gomod.yaml").write_text(
        "adapter: gomod\ndescription: Go modules in go.mod\nparameters: {dir: {required: true}}\n"
        "environments:\n  build:\n    read:\n      - file: '{dir}/go.mod'\n        format: lines\n"
        "        match: '^\\s+(?P<name>\\S+)\\s+(?P<version>v\\S+)'\n")
    (store / "runs.yaml").write_text(
        "adapter: runs\ndescription: runs a program\nenvironments:\n  operating:\n    read:\n"
        "      - command: [echo, 'tool 1.0']\n        format: lines\n        match: '(?P<name>\\S+) (?P<version>\\S+)'\n")
    defn, saved = adapters.install(adapters.fetch(str(store), "gomod.yaml"), cfg)
    assert saved == tmp_path / "conf" / "adapters" / "gomod.yaml" and adapters.find("gomod", adapters.dirs(cfg))
    with pytest.raises(adapters.AdapterError, match="runs these programs"):
        adapters.install(adapters.fetch(str(store), "runs.yaml"), cfg)
    adapters.install(adapters.fetch(str(store), "runs.yaml"), cfg, allow_commands=True)
    with pytest.raises(adapters.AdapterError, match="does not exist"):
        adapters.fetch(str(store), "missing.yaml")

    from smg import collectors
    (tmp_path / "go.mod").write_text("module x\nrequire (\n\tgithub.com/a/b v1.2.3\n)\n")
    go = collectors.build({"adapter": "gomod", "dir": str(tmp_path)}, "site", None, adapters.dirs(cfg))
    assert go.collect()["gomod/build"].index == {"github.com/a/b": {"version": "v1.2.3", "deps": []}}
    ran = collectors.build({"adapter": "runs"}, "site", None, adapters.dirs(cfg)).collect()
    assert ran["runs/operating"].index == {"tool": {"version": "1.0", "deps": []}}


def test_identity_can_be_described(tmp_path):
    pki.create_identity(tmp_path, "kali", ["kali.demo", "10.0.0.7"])
    peer = pki.own_peer_file(tmp_path, "kali", "https://kali.demo:8453")
    cert = pki.describe_cert(peer["tls_cert"])
    assert cert["subject"] == "CN=kali" and cert["self_signed"]
    assert cert["names"] == ["localhost", "127.0.0.1", "kali.demo", "10.0.0.7"]
    assert cert["sha256"] == pki.cert_fingerprint(peer["tls_cert"])
    assert len(pki.describe_signing_key(peer["signing_key"])["public_key_hex"]) == 64
    assert "PRIVATE" not in json.dumps(peer)             # a peer file never carries a private key


# -- certificate authority: one root of trust, no peer files ---------------------------------
def test_sites_enrol_with_an_authority_and_find_each_other(build, tmp_path):
    import threading
    from smg import ca, enrollment

    authority = tmp_path / "authority"
    root_sha = ca.init(authority, "Test CA", [])
    logged = []
    server = ca.make_server(authority, "127.0.0.1", 0, log=logged.append)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"https://localhost:{server.server_address[1]}"

    prod_cfg, prod_state = site(tmp_path, "producer", [{"type": "yocto", "build_dir": str(build), "name": "test"}])
    cons_cfg, cons_state = site(tmp_path, "consumer", [])
    cons_cfg["federation"]["public_url"] = ""
    root = enrollment.fetch_root(url)
    assert root["sha256"] == root_sha                      # what a person compares before joining

    # No token, a wrong token, and a token issued for another site are all refused.
    with pytest.raises(enrollment.EnrollmentError, match="no valid enrolment token"):
        enrollment.join(prod_cfg, url, "guess", root, [], {})
    other = ca.new_token(authority, "someone-else")
    with pytest.raises(enrollment.EnrollmentError, match="no valid enrolment token"):
        enrollment.join(prod_cfg, url, other, root, [], {})

    token = ca.new_token(authority, "producer")
    issued = enrollment.join(prod_cfg, url, token, root, ["build.example.org"],
                             {"organization": "Example Org", "unit": "Firmware", "country": "US"})
    cert = pki.describe_cert(issued["tls_cert"])
    assert cert["issuer"] == "CN=Test CA" and not cert["self_signed"]
    assert cert["subject"] == "C=US,OU=Firmware,O=Example Org,CN=producer"      # the fields the site supplied
    assert "build.example.org" in cert["names"]
    with pytest.raises(enrollment.EnrollmentError, match="no valid enrolment token"):
        enrollment.join(prod_cfg, url, token, root, [], {})                    # a token works once
    enrollment.join(cons_cfg, url, ca.new_token(authority, "consumer"), root, [], {})

    # The log: a keyword first, and every line short enough for a narrow terminal.
    assert "REFUSED producer: no valid enrolment token" in logged
    assert "CSR producer: build.example.org" in logged and "CSR consumer: local names only" in logged
    assert any(line.startswith("ISSUED producer cert ") for line in logged)
    assert all(line.split(" ")[0] in ca.LOG_COLORS for line in logged)
    stamp = time.struct_time((2026, 12, 14, 9, 5, 0, 0, 348, 0))
    assert ca.format_log("ISSUED mac cert 5f0c2a to 2027-12-14", now=stamp) == "# 09:05 ISSUED mac cert 5f0c2a to 2027-12-14"
    assert "\033[1;32mISSUED\033[0m mac" in ca.format_log("ISSUED mac cert 5f0c2a91", color=True, now=stamp)

    # The authority never signs a request whose name differs from the token's site.
    forged = enrollment.make_csr(cons_state, "producer", [], {})
    with pytest.raises(ca.CAError, match="common name"):
        ca.enroll(authority, "consumer", ca.new_token(authority, "consumer"), forged,
                  (pki.identity_dir(cons_state) / "signing.pub").read_text())

    for cfg in (prod_cfg, cons_cfg):
        cfg["federation"]["ca"] = {"url": url, "sync": 0}
    assert enrollment.sync(prod_cfg) == {"added": ["consumer"], "removed": []}
    assert enrollment.sync(cons_cfg) == {"added": ["producer"], "removed": []}
    assert pki.load_peers(cons_state)["producer"]["url"] == prod_cfg["federation"]["public_url"]

    # A daemon that was already running when its site joined has no authority in the
    # configuration it loaded. It reads the address `smg ca join` wrote, without a restart.
    import copy
    import yaml
    from smg.federation import Federation
    loaded_before = copy.deepcopy(cons_cfg)
    del loaded_before["federation"]["ca"]
    conf_file = tmp_path / "consumer-config.yaml"
    conf_file.write_text(yaml.safe_dump({"federation": {"ca": {"url": url, "sync": 0}}}))
    loaded_before["path"] = str(conf_file)
    running = Federation(loaded_before, store=None, log=lambda m: None)
    assert running.sync_authority(force=True) is not None
    assert running.conf["ca"]["url"] == url

    producer = Daemon(prod_cfg)
    producer.tick(); producer.tick()
    producer.federation.serve()
    consumer = Federation(cons_cfg, Store(cons_state))
    try:
        result = consumer.fetch_sbom("producer", "bash")
        assert result.ok, result.detail
        assert result.doc["metadata"]["component"]["version"] == "5.2.21"

        # A site whose certificate the root did not sign gets nowhere, even with a peer file.
        _, rogue_state = site(tmp_path, "rogue", [])
        rogue_cfg = json.loads(json.dumps(cons_cfg))
        rogue_cfg.update(site="rogue", state_dir=str(rogue_state))
        rogue_cfg["federation"]["ca"] = {}
        pki.add_peer(rogue_state, pki.own_peer_file(prod_state, "producer", prod_cfg["federation"]["public_url"]), ["sbom"])
        assert Federation(rogue_cfg, Store(rogue_state)).fetch_sbom("producer", "bash").status in ("untrusted", "unavailable")

        # A local setting survives a directory check; revocation removes the peer on both sides.
        peer_file = pki.peers_dir(cons_state) / "producer.json"
        record = json.loads(peer_file.read_text())
        record["local"] = {"scopes": ["sbom", "build-details"]}
        peer_file.write_text(json.dumps(record))
        enrollment.sync(cons_cfg)
        assert pki.load_peers(cons_state)["producer"]["scopes"] == ["sbom", "build-details"]

        ca.new_token(authority, "never-joined")
        assert ca.revoke(authority, "never-joined") == {"token_cancelled": True, "revoked": False}
        assert ca.revoke(authority, "consumer") == {"token_cancelled": True, "revoked": True}   # its unused renewal token goes too
        assert enrollment.standing(prod_cfg)["state"] == "valid"
        assert enrollment.standing(cons_cfg)["state"] == "revoked"      # the file's dates still look fine
        assert producer.federation.sync_authority(force=True) == {"added": [], "removed": ["consumer"]}
        assert consumer.fetch_sbom("producer", "bash").status == "denied"
    finally:
        producer.federation.server.shutdown()
        server.shutdown()
