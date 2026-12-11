"""The daemon: watch every configured environment and keep the knowledge graph current."""
from __future__ import annotations

import signal
import threading
import time
from datetime import datetime, timezone

from . import adapters, collectors, config, pki
from .api import App
from .federation import Federation
from .model import now_iso
from .store import Store


class Daemon:
    def __init__(self, cfg: dict):
        self.cfg = cfg
        self.started = now_iso()
        self.store = Store(config.state_dir(cfg))
        self.federation = Federation(cfg, self.store, self.log)
        self.collectors = [collectors.build(c, cfg["site"], self.federation.resolve, adapters.dirs(cfg)) for c in cfg["collectors"]]
        self._seen: dict[str, str] = {}        # collector -> fingerprint already collected
        self._pending: dict[str, str] = {}     # collector -> fingerprint waiting to settle
        self._deferred: dict[str, float] = {}  # collector -> when removals started being held back
        self._deferral_logged: dict[str, float] = {}
        self.stop = threading.Event()
        # A collector that was renamed or taken out of the configuration leaves the graph.
        names = {c.name for c in self.collectors}
        for source in self.store.sources(("build", "operating")):
            if self.store.meta[source]["collector"] not in names:
                self.store.remove(source)
                self.log(f"change  {source}  collector no longer configured, removed from the graph")

    @staticmethod
    def log(message: str):
        print(f"{datetime.now(timezone.utc).strftime('%H:%M:%SZ')}  smg  {message}", flush=True)

    def tick(self) -> bool:
        """Check every environment once. Returns True if the graph changed."""
        changed = False
        wanted = set()
        for collector in self.collectors:
            try:
                wanted |= set(collector.wanted())
                fingerprint = collector.fingerprint()
                if fingerprint == self._seen.get(collector.name):
                    self._pending.pop(collector.name, None)
                    continue
                # A build writes its outputs over several seconds. Collect only once two
                # consecutive checks see the same state, so a half-written build is never recorded.
                if self._pending.get(collector.name) != fingerprint and collector.name in self._seen:
                    self._pending[collector.name] = fingerprint
                    self.log(f"{collector.name}: change detected, waiting for it to settle")
                    continue
                started = time.time()
                observed = collector.collect()
                if self._defer(collector, observed):
                    continue
                for source, observation in observed.items():
                    events = self.store.replace(source, observation)
                    for event in events:
                        self.log(f"change  {source}  {event['text']}")
                    changed |= bool(events)
                # An environment that no longer exists (image deleted, tool uninstalled) leaves the graph.
                for source in self.store.sources(("build", "operating")):
                    if self.store.meta[source]["collector"] == collector.name and source not in observed:
                        self.store.remove(source)
                        self.log(f"change  {source}  environment no longer present, removed from the graph")
                        changed = True
                self._seen[collector.name] = fingerprint
                self._pending.pop(collector.name, None)
                self.log(f"{collector.name}: collected in {time.time() - started:.1f}s")
            except Exception as err:                       # one failing environment must not stop the rest
                self.log(f"{collector.name}: collection failed: {err.__class__.__name__}: {err}")
        self.federation.implicit = wanted
        return changed

    def _defer(self, collector, observed) -> bool:
        """Hold back an observation that drops components while the build tool is still running.

        Cleaning and rebuilding a recipe removes its packages for a few seconds. Recording that
        as "removed" and then "added" would be true but misleading, so removals wait until the
        build tool has finished (at most ten minutes). Additions and version changes never wait.
        """
        busy = getattr(collector, "busy", lambda: False)()
        drops = any(set(self.store.indexes.get(source, {})) - set(obs.index) for source, obs in observed.items())
        if not (busy and drops):
            self._deferred.pop(collector.name, None)
            return False
        since = self._deferred.setdefault(collector.name, time.time())
        if time.time() - since > 600:
            return False
        if since == self._deferred.get(collector.name) and not self._deferral_logged.get(collector.name) == since:
            self._deferral_logged[collector.name] = since
            self.log(f"{collector.name}: components are missing while a build is running; waiting for it to finish")
        return True

    def run(self):
        cfg = self.cfg
        self.log(f"site '{cfg['site']}', state in {cfg['state_dir']}, checking every {cfg['interval']}s")
        App(self).serve()
        if not pki.has_identity(config.state_dir(cfg)):
            self.log("federation disabled: no site identity (run: smg init)")
        elif cfg["federation"]["enabled"] and cfg["federation"]["public_url"]:
            self.federation.serve()
        else:
            # A site with no address for peers only asks; it opens no listening port.
            self.log("federation: querying peers only (no public_url, so no listener)")
        for sig in (signal.SIGINT, signal.SIGTERM):
            signal.signal(sig, lambda *_: self.stop.set())
        while not self.stop.is_set():
            self.tick()
            try:
                self.federation.sync_authority()
                if self.federation.refresh_due():
                    self.tick()                           # let dependents pick up the new answer now
            except Exception as err:
                self.log(f"federation refresh failed: {err.__class__.__name__}: {err}")
            self.stop.wait(float(cfg["interval"]))
        self.log("stopped")
