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


@pytest.fixture
def build(tmp_path):
    b = tmp_path / "build"
    write_pkg(b, "bash", "5.2.21", "base-files update-alternatives-opkg glibc (>= 2.39) ncurses-libtinfo (>= 6.4)")
    write_pkg(b, "base-files", "3.0.14")
    write_pkg(b, "glibc", "2.39", final="libc6")
    write_pkg(b, "ncurses-libtinfo", "6.4", "glibc", final="libtinfo5")
    write_pkg(b, "opkg-utils", "0.6.3", rprovides="update-alternatives-opkg", final="update-alternatives-opkg")
    write_pkg(b, "bash-dbg", "5.2.21")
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
    assert index["bash"] == {"version": "5.2.21",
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

        # A rebuild at the producer reaches the consumer on the next refresh.
        write_pkg(build, "bash", "5.2.37", "base-files glibc ncurses-libtinfo")
        producer.tick(); producer.tick()
        consumer.federation.refresh_due()
        assert consumer.federation.resolve("producer", "bash") == "5.2.37"
        assert any(e["text"] == "bash 5.2.21 -> 5.2.37" and e["source"] == "peer/producer/bash"
                   for e in consumer.store.changes())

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
        assert consumer.federation.resolve("producer", "bash") == "5.2.37"   # last accepted answer is kept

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
