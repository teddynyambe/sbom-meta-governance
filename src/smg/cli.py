"""smg: command line for the SBOM metadata governance daemon."""
from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from pathlib import Path

import yaml

from . import __version__, adapters, collectors, config, pki, service


# -- talking to the running daemon ----------------------------------------------------------
def call(cfg: dict, path: str, body: bytes | None = None, raw: bool = False):
    request = urllib.request.Request(config.api_url(cfg) + path, data=body, method="POST" if body is not None else "GET")
    try:
        with urllib.request.urlopen(request, timeout=120) as response:
            data = response.read()
    except urllib.error.HTTPError as err:
        detail = err.read().decode(errors="replace")
        try:
            detail = json.loads(detail).get("error", detail)
        except ValueError:
            pass
        raise SystemExit(f"error: {detail}")
    except (urllib.error.URLError, OSError):
        raise SystemExit(f"The smg daemon is not running at {config.api_url(cfg)}. Start it with: smg daemon")
    return data.decode() if raw else json.loads(data)


def table(rows: list[list], header: list[str]):
    rows = [[("" if c is None else str(c)) for c in row] for row in rows]
    widths = [max(len(header[i]), *(len(r[i]) for r in rows)) if rows else len(header[i]) for i in range(len(header))]
    print("  ".join(h.ljust(w) for h, w in zip(header, widths)))
    print("  ".join("-" * w for w in widths))
    for row in rows:
        print("  ".join(c.ljust(w) for c, w in zip(row, widths)))


def print_event(event: dict):
    print(f"{event['time']}  #{event['seq']:<5} {event['source']:<28} {event['text']}")


def vulns_text(vulns: list[dict]) -> str:
    return ", ".join(f"{v['id']} ({v.get('severity')} {v.get('score')})" for v in vulns) or "none reported"


def federation_table(rows: list[dict]):
    table([[f["peer"], f["component"], f.get("status"), f.get("version"),
            f.get("producer") if f.get("producer") != f.get("version") else "same", f.get("issued"), f.get("detail")]
           for f in rows], ["peer", "component", "status", "in use here", "producer builds", "last answer issued", "detail"])


def print_offers(offers: list[dict]):
    for o in offers:
        print(f"\n{o['peer']} builds {o['component']} {o['offered']}; this site uses {o['in_use']}.")
        print(f"  vulnerabilities reported for {o['offered']}: {vulns_text(o['vulnerabilities'])}")
        print(f"  vulnerabilities reported for {o['in_use']} (in use): {vulns_text(o['in_use_vulnerabilities'])}")
        if o["declined"]:
            print(f"  declined {o['declined']['time']}" + (f": {o['declined']['reason']}" if o["declined"]["reason"] else ""))
        else:
            print(f"  decide:  smg adopt {o['component']}   or   smg decline {o['component']} --reason \"...\"")


# -- commands -------------------------------------------------------------------------------
def cmd_init(args):
    path = Path(args.config).expanduser() if args.config else config.DEFAULT_PATH
    if path.exists() and not args.force:
        raise SystemExit(f"{path} already exists. Edit it, or pass --force to replace it.")
    cfg = json.loads(json.dumps(config.DEFAULTS))
    if args.site:
        cfg["site"] = args.site
    if args.state_dir:
        cfg["state_dir"] = args.state_dir
    cfg["api"]["port"] = args.api_port
    cfg["federation"]["listen"]["port"] = args.federation_port
    names = args.san or []
    # Without a name peers can dial, this site only makes federated queries; it does not answer them.
    cfg["federation"]["public_url"] = args.public_url or \
        (f"https://{names[0]}:{args.federation_port}" if names else "")
    params = {}
    for pair in args.param or []:
        key, sep, value = pair.partition("=")
        if not sep:
            raise SystemExit(f"--param takes key=value, not '{pair}'")
        params[key] = value
    members = []
    manifests = list(args.manifest or [])
    for kind in args.adapter or []:
        if kind == "yocto":
            if not args.build_dir:
                raise SystemExit("--adapter yocto needs --build-dir (the directory that holds conf/ and tmp*/)")
            member = {"adapter": "yocto", "build_dir": str(Path(args.build_dir).expanduser())}
            for key in ("machine", "image"):
                if getattr(args, key):
                    member[key] = getattr(args, key)
        elif kind == "manifest":
            if not manifests:
                raise SystemExit("each --adapter manifest needs its own --manifest (path to sbom-manifest.yaml)")
            member = {"adapter": "manifest", "manifest": str(Path(manifests.pop(0)).expanduser().resolve())}
        else:
            search = [path.parent / "adapters", adapters.bundled_dir()]
            definition = adapters.find(kind, search)
            if definition is None:
                raise SystemExit(f"Unknown adapter '{kind}'. See: smg adapter list   and   smg adapter list --store")
            member = {"adapter": kind}
            for key, spec in (definition.get("parameters") or {}).items():
                if key in params:
                    member[key] = params[key]
                elif (spec or {}).get("required"):
                    raise SystemExit(f"--adapter {kind} needs --param {key}=...  ({(spec or {}).get('description', '')})")
        members.append(member)
    if len(members) == 1:
        collector = members[0]
        if args.name or collector["adapter"] == "yocto":
            collector["name"] = args.name or "yocto"
        cfg["collectors"].append(collector)
    elif members:
        if not args.name:
            raise SystemExit("Several adapters form one build environment: give it a name with --name")
        cfg["collectors"].append({"name": args.name, "chain": members})
    saved = config.save(cfg, path)
    cfg = config.load(saved)
    state = config.state_dir(cfg)
    if pki.has_identity(state) and not args.new_identity:
        print(f"Kept the existing site identity in {pki.identity_dir(state)}")
    else:
        pki.create_identity(state, cfg["site"], names)
        print(f"Created site identity in {pki.identity_dir(state)} (valid for: localhost, 127.0.0.1"
              + "".join(f", {n}" for n in names) + ")")
    print(f"Wrote {saved}")
    print("Next: smg daemon        (or: smg service install)")


def cmd_daemon(args):
    from .daemon import Daemon
    Daemon(config.load(args.config)).run()


def cmd_status(args):
    cfg = config.load(args.config)
    status = call(cfg, "/api/status")
    print(f"site {status['site']}   smg {status['version']}   running since {status['started']}   "
          f"last change #{status['seq']}")
    print()
    table([[s, v["kind"], v["components"], v["triples"]] for s, v in status["sources"].items()],
          ["source", "environment", "components", "triples"])
    print(f"\ndrift between build and operating environments: {status['drift']} component(s)"
          + ("  (see: smg drift)" if status["drift"] else ""))
    if status["federation"]:
        print()
        federation_table(status["federation"])
    print_offers(status.get("offers", []))
    if status.get("vulnerabilities"):
        print(f"\nvulnerability reports in the graph: {status['vulnerabilities']}  (see: smg vulns)")
    print(f"\npeers: {', '.join(status['peers']) or 'none'}   plug-ins: {', '.join(status['plugins']) or 'none'}")


def cmd_changes(args):
    cfg = config.load(args.config)
    since = 0
    events = call(cfg, f"/api/changes?since=0&limit={args.limit}")
    for event in events:
        print_event(event)
    since = events[-1]["seq"] if events else call(cfg, "/api/status")["seq"]
    if not args.follow:
        return
    print("-- waiting for changes (Ctrl-C to stop) --", flush=True)
    try:
        while True:
            time.sleep(1)
            for event in call(cfg, f"/api/changes?since={since}"):
                print_event(event)
                sys.stdout.flush()
                since = event["seq"]
    except KeyboardInterrupt:
        print()


def cmd_show(args):
    cfg = config.load(args.config)
    detail = call(cfg, "/api/component?name=" + urllib.parse.quote(args.component))
    if not detail["held"]:
        raise SystemExit(f"No component named '{args.component}' in the graph.")
    names = {"federated": "from peer, in use", "offer": "from peer, not adopted"}
    table([[names.get(h["kind"], h["kind"]), h["version"], h["source"], ", ".join(h["depends_on"]) or "-",
            vulns_text(h["vulnerabilities"]) if h["vulnerabilities"] else "-"] for h in detail["held"]],
          ["environment", "version", "source", "depends on", "vulnerabilities"])
    if detail["dependents"]:
        shown = detail["dependents"][:15]
        more = len(detail["dependents"]) - len(shown)
        print(f"\nrequired by: {', '.join(shown)}" + (f" and {more} more" if more > 0 else ""))


def cmd_drift(args):
    drift = call(config.load(args.config), "/api/drift")
    if not drift:
        print("No drift: every component has the same version in its build and operating environments.")
        return
    table([[d["component"], d["build"], d["operating"], d["collector"]] for d in drift],
          ["component", "build environment", "operating environment", "collector"])


def cmd_offers(args):
    offers = call(config.load(args.config), "/api/offers")
    if not offers:
        print("No offers: every peer builds the version this site uses.")
    print_offers(offers)


def cmd_decide(args):
    cfg = config.load(args.config)
    body = {"component": args.component, "peer": args.peer}
    if args.cmd == "adopt":
        done = call(cfg, "/api/federation/adopt", json.dumps(body).encode())
        print(f"Adopted {done['component']} {done['adopted']} from {done['peer']} (was {done['was']}). "
              f"Dependents in the graph now point at {done['adopted']}.")
    else:
        done = call(cfg, "/api/federation/decline", json.dumps({**body, "reason": args.reason or ""}).encode())
        print(f"Declined {done['component']} {done['declined']} from {done['peer']}. Still using {done['in_use']}. "
              f"The offer stays visible in the graph, marked declined.")


def cmd_vulns(args):
    rows = call(config.load(args.config), "/api/vulnerabilities?component=" + urllib.parse.quote(args.component or ""))
    order = ["none", "low", "medium", "high", "critical"]
    rows = [r for r in rows if order.index(r.get("severity", "none")) >= order.index(args.min)]
    if not rows:
        print("No vulnerability reports" + (f" for {args.component}." if args.component else " at this severity."))
        return
    names = {"federated": "from peer, in use", "offer": "from peer, not adopted"}
    shown = rows[:args.limit]
    table([[r["id"], r["severity"], r["score"], r["component"], r["version"], names.get(r["kind"], r["kind"]),
            r["source"]] for r in shown], ["vulnerability", "severity", "CVSS", "component", "version", "environment", "source"])
    if len(rows) > len(shown):
        print(f"\n{len(rows) - len(shown)} more (use -n, --min or name a component)")
    if args.component and len(shown) <= 5:
        for r in shown:
            print(f"\n{r['id']}: {r.get('summary', '')}\n  {r.get('url', '')}")


def cmd_query(args):
    text = Path(args.sparql).read_text() if Path(args.sparql).is_file() else args.sparql
    result = call(config.load(args.config), "/api/sparql", text.encode())
    if result["type"] == "SELECT":
        table(result["rows"], result["columns"])
        print(f"\n{len(result['rows'])} row(s)")
    elif result["type"] == "ASK":
        print(result["boolean"])
    else:
        print(result["turtle"])


def cmd_export(args):
    path = "/api/export" + (f"?source={urllib.parse.quote(args.source)}" if args.source else "")
    text = call(config.load(args.config), path, raw=True)
    if args.output:
        Path(args.output).write_text(text)
        print(f"Wrote {args.output}")
    else:
        print(text)


def cmd_ui(args):
    cfg = config.load(args.config)
    status = call(cfg, "/api/status")
    if "ui" not in status["plugins"]:
        raise SystemExit("The graph viewer plug-in is not installed in this environment.\n"
                         "Install sbom-meta-governance-ui with pip, then restart the daemon.")
    url = config.api_url(cfg) + "/ui/"
    print(url)
    if not args.no_browser:
        webbrowser.open(url)


def print_public_identity(tls_cert: str, signing_key: str, pem: bool):
    cert = pki.describe_cert(tls_cert)
    print("TLS certificate (identifies the site on the connection; both sides must present one)")
    print(f"  subject            {cert['subject']}" + ("   (self-signed, no certificate authority)" if cert["self_signed"] else ""))
    if not cert["self_signed"]:
        print(f"  issued by          {cert['issuer']}   (a certificate authority)")
    print(f"  valid for names    {', '.join(cert['names'])}")
    print(f"  valid              {cert['not_before']} to {cert['not_after']}")
    print(f"  public key         {cert['public_key']}, signed with {cert['signature']}")
    print(f"  serial             {cert['serial']}")
    print(f"  sha256 fingerprint {cert['sha256']}")
    key = pki.describe_signing_key(signing_key)
    print("Signing key (signs every SBOM the site sends; separate from the TLS key)")
    print(f"  algorithm          {key['algorithm']}")
    print(f"  public key         {key['public_key_hex']}")
    if pem:
        print("\n" + tls_cert.strip() + "\n\n" + signing_key.strip())


def cmd_identity(args):
    cfg = config.load(args.config)
    state = config.state_dir(cfg)
    ident = pki.identity_dir(state)
    if not pki.has_identity(state):
        raise SystemExit("This site has no identity yet. Create one with: smg init")
    print(f"Site '{cfg['site']}'   identity in {ident}\n")
    print("PUBLIC: what `smg peer export` puts in the peer file you give to other sites\n")
    print_public_identity((ident / "tls.crt").read_text(), (ident / "signing.pub").read_text(), args.pem or args.private)
    print(f"\nPRIVATE: never leaves this machine, never in a peer file (files readable by you only)\n")
    for file, purpose in (("tls.key", "proves this site owns the certificate above"),
                          ("signing.key", "produces the signatures on outgoing SBOMs")):
        print(f"  {ident / file}   {purpose}")
    if args.private:
        print("\nShown because you passed --private. Anyone who copies the text below can pose as this site.\n"
              "After showing it outside a demonstration, replace it: smg init --force --new-identity\n")
        for file in ("tls.key", "signing.key"):
            print(f"# {file}\n{(ident / file).read_text().strip()}\n")
    else:
        print("\n  (print them with --private; do that only for a demonstration)")


def cmd_ca(args):
    from . import ca, enrollment
    directory = Path(getattr(args, "dir", None) or ca.default_dir()).expanduser()
    try:
        # -- the authority's side --------------------------------------------------------
        if args.ca_cmd == "init":
            sha = ca.init(directory, args.name, args.san or [], args.force)
            print(f"Created certificate authority '{args.name}' in {directory}")
            print(f"Root fingerprint (sha256), which sites check when they join:\n  {sha}")
            print("Next: smg ca serve     and, for each site:  smg ca token <site>")
        elif args.ca_cmd == "serve":
            wanted = os.environ.get("SMG_LOG_COLOR", "")
            color = "NO_COLOR" not in os.environ and (wanted == "1" or (wanted != "0" and sys.stdout.isatty()))
            log = lambda m: print(ca.format_log(m, color), flush=True)
            if not (directory / "root.crt").exists():
                names = args.san or [n for n in os.environ.get("SMG_CA_SANS", "").replace(",", " ").split() if n]
                ca.init(directory, args.name or os.environ.get("SMG_CA_NAME", "SBOM Governance CA"), names)
                log(f"CREATED a new authority in {directory}")
            server = ca.make_server(directory, args.host, args.port, log)
            log(f"STARTED '{ca.root_info(directory)['name']}' on {args.host}:{args.port}")
            log(f"ROOT {ca.root_info(directory)['sha256']}")
            signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
            try:
                server.serve_forever()
            except KeyboardInterrupt:
                log("STOPPED")
        elif args.ca_cmd == "token":
            token = ca.new_token(directory, args.site)
            print(f"Enrolment token for site '{args.site}' (works once, for {ca.TOKEN_HOURS} hours):\n  {token}")
            print(f"Root fingerprint:\n  {ca.root_info(directory)['sha256']}")
            print(f"On that site:\n  smg ca join https://<this-host>:<port> --token {token} \\\n"
                  f"      --fingerprint {ca.root_info(directory)['sha256']}")
        elif args.ca_cmd == "sites":
            rows = ca.listing(directory)["sites"]
            table([[r["name"], r["url"], r["subject"], r["issued"], r["not_after"][:10], r["revoked"] or "-",
                    r["sha256"][:16]] for r in rows],
                  ["site", "address", "subject", "issued", "valid until", "revoked", "certificate"])
        elif args.ca_cmd == "revoke":
            done = ca.revoke(directory, args.site)
            if done["token_cancelled"]:
                print(f"Cancelled the unused enrolment token for '{args.site}'.")
            if done["revoked"]:
                print(f"Revoked the certificate of '{args.site}'. Sites drop it at their next directory check.")
            if not any(done.values()):
                print(f"'{args.site}' has no unused token and is not an enrolled, unrevoked site")
        elif args.ca_cmd == "root":
            info = ca.root_info(directory)
            print(f"Authority '{info['name']}', root valid until {info['not_after']}\nsha256 fingerprint {info['sha256']}")
            if args.pem:
                print("\n" + info["root_cert"].strip())
        # -- a site's side ---------------------------------------------------------------
        elif args.ca_cmd == "join":
            cfg = config.load(args.config)
            root = enrollment.fetch_root(args.url)
            print(f"Authority '{root['name']}' at {args.url}\n  root fingerprint (sha256) {root['sha256']}")
            if args.fingerprint:
                if args.fingerprint.replace(":", "").lower() != root["sha256"]:
                    raise SystemExit("This is NOT the fingerprint you gave. Nothing was sent. "
                                     "Check the address, or ask the authority's operator.")
                print("  matches the fingerprint you gave")
            elif not args.yes:
                answer = input("Is this the fingerprint the authority's operator gave you? [y/N] ")
                if answer.strip().lower() not in ("y", "yes"):
                    raise SystemExit("Not joined.")
            fields = {k: getattr(args, k) for k in ca.SUBJECT_FIELDS if getattr(args, k)}
            issued = enrollment.join(cfg, args.url, args.token, root, args.san or [], fields, args.new_key)
            saved = yaml.safe_load(Path(cfg["path"]).read_text()) or {}
            saved.setdefault("federation", {}).setdefault("ca", {})["url"] = args.url
            Path(cfg["path"]).write_text(yaml.safe_dump(saved, sort_keys=False))
            cert = pki.describe_cert(issued["tls_cert"])
            print(f"\nThis site now presents a certificate issued by the authority:\n"
                  f"  subject  {cert['subject']}\n  issuer   {cert['issuer']}\n"
                  f"  names    {', '.join(cert['names'])}\n  valid    {cert['not_before']} to {cert['not_after']}")
            cfg = config.load(cfg["path"])
            result = enrollment.sync(cfg)
            peers = sorted(n for n, p in pki.load_peers(config.state_dir(cfg)).items() if p.get("ca"))
            print(f"Peers from the authority's directory: {', '.join(peers) or 'none yet'}")
            print("The running daemon picks the new certificate up by itself; no restart is needed.")
        elif args.ca_cmd == "sync":
            cfg = config.load(args.config)
            result = enrollment.sync(cfg)
            print(f"added or updated: {', '.join(result['added']) or 'none'}   removed: {', '.join(result['removed']) or 'none'}")
        elif args.ca_cmd == "status":
            cfg = config.load(args.config)
            state = config.state_dir(cfg)
            conf = cfg["federation"].get("ca") or {}
            if not conf.get("url") or not enrollment.root_path(state).exists():
                print("This site has not joined a certificate authority. Peers are added by hand (smg peer add).")
                return
            root = pki.describe_cert(enrollment.root_path(state).read_text())
            own = pki.describe_cert((pki.identity_dir(state) / "tls.crt").read_text())
            print(f"Authority   {conf['url']}\n  root      {root['subject']}, valid until {root['not_after']}\n"
                  f"  sha256    {root['sha256']}")
            print(f"This site   {own['subject']}\n  issued by {own['issuer']}, dates {own['not_before']} to {own['not_after']}")
            now = enrollment.standing(cfg)
            label = {"valid": "VALID", "revoked": "REVOKED", "superseded": "SUPERSEDED", "not_listed": "NOT LISTED",
                     "expired": "EXPIRED", "unknown": "UNKNOWN"}[now["state"]]
            print(f"  standing  {label}: {now['detail']}")
            peers = pki.load_peers(state)
            table([[p["name"], "authority" if p.get("ca") else "added by hand", p.get("url", ""),
                    ", ".join(p["scopes"]), p["fingerprint"][:16]] for p in peers.values()],
                  ["peer", "trusted through", "address", "may request", "certificate"])
    except (ca.CAError, enrollment.EnrollmentError) as err:
        raise SystemExit(f"error: {err}")


def cmd_peer(args):
    cfg = config.load(args.config)
    state = config.state_dir(cfg)
    if args.peer_cmd == "show":
        peer = pki.load_peers(state).get(args.name)
        if not peer:
            raise SystemExit(f"No peer '{args.name}'. See: smg peer list")
        print(f"Peer '{peer['name']}'   reached at {peer.get('url') or '(no URL: it can call us, we cannot call it)'}")
        print(f"May request from this site: {', '.join(peer['scopes'])}\n")
        print("What this site holds about the peer (public material only; its private keys stay with it)\n")
        print_public_identity(peer["tls_cert"], peer["signing_key"], args.pem)
        return
    if args.peer_cmd == "export":
        text = json.dumps(pki.own_peer_file(state, cfg["site"], cfg["federation"]["public_url"]), indent=2)
        if args.output:
            Path(args.output).write_text(text + "\n")
            print(f"Wrote {args.output}. Give this file to the other site; it holds no secrets.")
        else:
            print(text)
    elif args.peer_cmd == "add":
        record = pki.add_peer(state, json.loads(Path(args.file).read_text()), args.scope or ["sbom"], args.url)
        print(f"Trusting peer '{record['name']}' at {record.get('url') or '(no URL: it can call us, we cannot call it)'}")
        print(f"  certificate sha256 {record['fingerprint']}")
        print(f"  may request: {', '.join(record['scopes'])}")
    elif args.peer_cmd == "list":
        peers = pki.load_peers(state)
        if not peers:
            print("No peers. Add one with: smg peer add <file>")
            return
        table([[p["name"], p.get("url", ""), ", ".join(p["scopes"]), p["fingerprint"][:16]] for p in peers.values()],
              ["peer", "url", "may request", "certificate"])
    elif args.peer_cmd == "set":
        file = pki.peers_dir(state) / f"{args.name}.json"
        if not file.exists():
            raise SystemExit(f"No peer '{args.name}'. See: smg peer list")
        peer = json.loads(file.read_text())
        local = peer.setdefault("local", {})
        if args.url is not None:                 # "" returns to the address in the directory
            local["url"] = args.url
            peer["url"] = args.url or peer.get("directory_url", "")
            if not args.url:
                local.pop("url")
        if args.scope:
            local["scopes"] = peer["scopes"] = args.scope
        file.write_text(json.dumps(peer, indent=2))
        print(f"Peer '{args.name}': address {peer.get('url') or '(none)'}, may request: {', '.join(peer['scopes'])}")
    elif args.peer_cmd == "remove":
        (pki.peers_dir(state) / f"{args.name}.json").unlink(missing_ok=True)
        print(f"Removed peer '{args.name}'")


def cmd_federate(args):
    cfg = config.load(args.config)
    if args.fed_cmd == "pull":
        state = call(cfg, "/api/federation/pull", json.dumps({"peer": args.peer, "component": args.component}).encode())
        print(f"{args.component} from {args.peer}: {state['status']}"
              + (f", in use {state['version']}, producer builds {state.get('producer')}, issued {state['issued']}"
                 if state.get("version") else f" ({state.get('detail', '')})"))
        if state.get("version"):
            print("In the graph and subscribed: it will be re-queried on the refresh timer.")
        return
    if args.fed_cmd == "drop":
        call(cfg, "/api/federation/drop", json.dumps({"peer": args.peer, "component": args.component}).encode())
        print(f"Dropped {args.component} from {args.peer}")
        return
    if args.fed_cmd == "status":
        rows = call(cfg, "/api/federation")
        federation_table(rows)
        print_offers(call(cfg, "/api/offers"))
        return

    # hello / sbom / get talk to the peer directly and do not need the local daemon.
    from .federation import Federation
    fed = Federation(cfg, store=None, log=lambda m: None)
    if args.fed_cmd == "hello":
        result = fed.get(args.peer, "/federation/v1/hello", signed=False)
    elif args.fed_cmd == "get":
        result = fed.get(args.peer, args.path, signed=not args.unsigned)
    else:
        result = fed.fetch_sbom(args.peer, args.component, args.env)
    if result.status in ("unavailable", "untrusted", "unknown_peer"):
        raise SystemExit(f"{args.peer}: {result.status}: {result.detail}")
    print(f"{args.peer}: HTTP {result.http}", file=sys.stderr)
    if result.status == "rejected":
        raise SystemExit(f"REJECTED: {result.detail}")
    if not result.ok:
        raise SystemExit(f"{result.status}: {result.detail}")
    if args.fed_cmd != "hello" and not getattr(args, "unsigned", False):
        print("signature verifies under the key pinned for this peer: ACCEPTED", file=sys.stderr)
    text = json.dumps(result.doc, indent=2)
    output = getattr(args, "output", None)
    if output:
        Path(output).write_text(text + "\n")
        print(f"Wrote {output}", file=sys.stderr)
    else:
        print(text)


def cmd_service(args):
    if args.service_cmd == "install":
        cfg = config.load(args.config)
        print(service.install(cfg["path"], cfg["state_dir"]))
    else:
        print(service.uninstall())


def cmd_adapter(args):
    path = Path(args.config).expanduser() if args.config else config.DEFAULT_PATH
    cfg = config.load(path) if path.exists() else {**config.DEFAULTS, "path": str(path)}
    search = adapters.dirs(cfg)
    store = getattr(args, "store", None) or cfg["adapters"]["store"]
    try:
        if args.adapter_cmd == "list":
            if args.store_listing:
                index = yaml.safe_load(adapters.fetch(store, "index.yaml")) or {}
                have = {a["name"] for a in adapters.available(search)}
                print(f"Adapter store: {store}\n")
                table([[n, ", ".join(e.get("environments", [])), "yes" if e.get("runs_commands") else "no",
                        "yes" if n in have else "no", e.get("description")]
                       for n, e in sorted((index.get("adapters") or {}).items())],
                      ["adapter", "environments", "runs commands", "available here", "description"])
            else:
                table([[a["name"], a["origin"], "yes" if a["commands"] else "no", a["description"]]
                       for a in adapters.available(search)], ["adapter", "origin", "runs commands", "description"])
        elif args.adapter_cmd == "show":
            for directory in search:
                file = Path(directory) / f"{args.name}.yaml"
                if file.exists():
                    print(f"# {file}\n{file.read_text()}", end="")
                    return
            raise SystemExit(f"'{args.name}' is built in (Python code)" if args.name in adapters.BUILT_IN
                             else f"No adapter '{args.name}' here. In the store? smg adapter list --store")
        elif args.adapter_cmd == "install":
            local = Path(args.name).expanduser()
            if local.suffix in (".yaml", ".yml") and local.exists():
                text, origin = local.read_text(), str(local)
            else:
                text, origin = adapters.fetch(store, f"{args.name}.yaml"), store
            defn, saved = adapters.install(text, cfg, args.allow_commands)
            print(f"Installed adapter '{defn['adapter']}' from {origin}\n  {saved}")
            needs = [f"{k}: ..." for k, v in (defn.get("parameters") or {}).items() if (v or {}).get("required")]
            print("Use it under 'collectors:' in " + cfg["path"] + ":\n  - adapter: " + defn["adapter"]
                  + "".join(f"\n    {n}" for n in needs))
        elif args.adapter_cmd == "remove":
            file = adapters.user_dir(cfg) / f"{args.name}.yaml"
            if not file.exists():
                raise SystemExit(f"No installed adapter '{args.name}' in {file.parent} (bundled adapters cannot be removed)")
            file.unlink()
            print(f"Removed {file}")
        elif args.adapter_cmd == "test":
            local = Path(args.name).expanduser()
            conf = {"name": "test"}
            for pair in args.param or []:
                key, _, value = pair.partition("=")
                conf[key] = value
            if local.suffix in (".yaml", ".yml") and local.exists():
                from .collectors.declarative import DeclarativeCollector
                collector = DeclarativeCollector(conf, cfg["site"], None, adapters.parse(local.read_text()))
            else:
                collector = collectors.build({**conf, "adapter": args.name}, cfg["site"], None, search)
            observed = collector.collect()
            if not observed:
                print("The definition is valid, but nothing was found: check the parameters and that the files exist.")
            for source, obs in observed.items():
                print(f"\n{obs.kind} environment: {len(obs.index)} component(s)")
                rows = sorted(obs.index.items())
                table([[n, e["version"], ", ".join(e["deps"][:6]) + (" ..." if len(e["deps"]) > 6 else "")]
                       for n, e in rows[:args.limit]], ["component", "version", "depends on"])
                if len(rows) > args.limit:
                    print(f"... and {len(rows) - args.limit} more (-n to show more)")
    except adapters.AdapterError as err:
        raise SystemExit(f"error: {err}")


def main(argv=None):
    parser = argparse.ArgumentParser(prog="smg", description="SBOM metadata governance")
    parser.add_argument("--config", help=f"configuration file (default {config.DEFAULT_PATH})")
    parser.add_argument("--version", action="version", version=f"smg {__version__}")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("init", help="configure this site and create its identity")
    p.add_argument("--site", help="name other sites will know this one by")
    p.add_argument("--adapter", action="append",
                   help="kind of build system to watch: yocto, manifest, or any name from `smg adapter list`. "
                        "Repeat to chain several adapters into one build environment")
    p.add_argument("--param", action="append", metavar="KEY=VALUE", help="a parameter of the adapter, e.g. dir=~/app")
    p.add_argument("--build-dir", help="yocto: the build directory")
    p.add_argument("--machine", help="yocto: MACHINE (found automatically if there is only one)")
    p.add_argument("--image", help="yocto: image name, e.g. core-image-minimal")
    p.add_argument("--manifest", action="append",
                   help="manifest: path to sbom-manifest.yaml (repeat, once for each --adapter manifest)")
    p.add_argument("--name", help="name for this build environment")
    p.add_argument("--san", action="append", help="host name or IP peers use to reach this site (repeatable)")
    p.add_argument("--public-url", help="URL peers use to reach this site's federation listener")
    p.add_argument("--api-port", type=int, default=8750)
    p.add_argument("--federation-port", type=int, default=8453)
    p.add_argument("--state-dir")
    p.add_argument("--force", action="store_true", help="replace an existing configuration")
    p.add_argument("--new-identity", action="store_true", help="replace the site keys (peers must re-add this site)")
    p.set_defaults(fn=cmd_init)

    sub.add_parser("daemon", help="run the daemon in this terminal").set_defaults(fn=cmd_daemon)
    sub.add_parser("status", help="what the graph currently holds").set_defaults(fn=cmd_status)

    p = sub.add_parser("changes", help="the change log")
    p.add_argument("-f", "--follow", action="store_true", help="keep printing changes as they happen")
    p.add_argument("-n", "--limit", type=int, default=20)
    p.set_defaults(fn=cmd_changes)

    p = sub.add_parser("show", help="one component across all environments")
    p.add_argument("component")
    p.set_defaults(fn=cmd_show)

    sub.add_parser("drift", help="components built at a different version than deployed").set_defaults(fn=cmd_drift)

    sub.add_parser("offers", help="versions peers build that this site has not adopted").set_defaults(fn=cmd_offers)
    for name, text in (("adopt", "start using the version a peer offers"),
                       ("decline", "record that an offered version will not be used")):
        p = sub.add_parser(name, help=text)
        p.add_argument("component")
        p.add_argument("--peer", help="needed only if several peers offer this component")
        if name == "decline":
            p.add_argument("--reason", help="why, e.g. the CVE that rules it out")
        p.set_defaults(fn=cmd_decide)

    p = sub.add_parser("vulns", help="vulnerability reports in the graph, worst first")
    p.add_argument("component", nargs="?")
    p.add_argument("--min", choices=["none", "low", "medium", "high", "critical"], default="none")
    p.add_argument("-n", "--limit", type=int, default=30)
    p.set_defaults(fn=cmd_vulns)

    p = sub.add_parser("query", help="run SPARQL (text or a file) against the graph")
    p.add_argument("sparql")
    p.set_defaults(fn=cmd_query)

    p = sub.add_parser("export", help="the graph as Turtle")
    p.add_argument("--source")
    p.add_argument("-o", "--output")
    p.set_defaults(fn=cmd_export)

    p = sub.add_parser("ui", help="open the graph viewer (needs the UI plug-in)")
    p.add_argument("--no-browser", action="store_true")
    p.set_defaults(fn=cmd_ui)

    p = sub.add_parser("identity", help="show this site's certificate and keys")
    p.add_argument("--pem", action="store_true", help="also print the public PEM text")
    p.add_argument("--private", action="store_true", help="also print the private keys (demonstrations only)")
    p.set_defaults(fn=cmd_identity)

    p = sub.add_parser("peer", help="manage trusted peer sites")
    ps = p.add_subparsers(dest="peer_cmd", required=True)
    x = ps.add_parser("export", help="write this site's peer file")
    x.add_argument("-o", "--output")
    x = ps.add_parser("add", help="trust another site's peer file")
    x.add_argument("file")
    x.add_argument("--scope", action="append", help="what the peer may request: sbom, build-details (default sbom)")
    x.add_argument("--url", help="override the URL in the peer file (e.g. an SSH tunnel on localhost)")
    ps.add_parser("list")
    x = ps.add_parser("show", help="the certificate and signing key held for a peer")
    x.add_argument("name")
    x.add_argument("--pem", action="store_true", help="also print the PEM text")
    x = ps.add_parser("set", help="change what this site allows a peer, or the address it uses for it")
    x.add_argument("name")
    x.add_argument("--url", help="address to use for this peer, e.g. an SSH tunnel ('' = the published one)")
    x.add_argument("--scope", action="append", help="what the peer may request: sbom, build-details")
    x = ps.add_parser("remove")
    x.add_argument("name")
    p.set_defaults(fn=cmd_peer)

    p = sub.add_parser("ca", help="certificate authority: one root of trust, certificates issued from CSRs")
    cs = p.add_subparsers(dest="ca_cmd", required=True)
    def authority(name, text):
        x = cs.add_parser(name, help=text)
        x.add_argument("--dir", help="the authority's state directory (default $SMG_CA_DIR or ~/.local/share/smg-ca)")
        return x
    x = authority("init", "authority: create the root of trust")
    x.add_argument("--name", default="SBOM Governance CA", help="the authority's name, in the root certificate")
    x.add_argument("--san", action="append", help="host name or IP sites use to reach this service (repeatable)")
    x.add_argument("--force", action="store_true")
    x = authority("serve", "authority: run the service that signs CSRs and publishes the directory")
    x.add_argument("--host", default="0.0.0.0")
    x.add_argument("--port", type=int, default=int(os.environ.get("SMG_CA_PORT", 8455)))
    x.add_argument("--name", help="used only if the authority has to be created first")
    x.add_argument("--san", action="append")
    x = authority("token", "authority: allow one site to enrol (one-time token)")
    x.add_argument("site")
    authority("sites", "authority: the directory of enrolled sites")
    x = authority("revoke", "authority: un-enrol a site (cancel its unused token, revoke its certificate)")
    x.add_argument("site")
    x = authority("root", "authority: the root certificate's fingerprint")
    x.add_argument("--pem", action="store_true")
    x = cs.add_parser("join", help="site: send a CSR to the authority and install the certificate it issues")
    x.add_argument("url", help="the authority's address, e.g. https://ca.example.org:8455")
    x.add_argument("--token", required=True, help="one-time enrolment token from the authority's operator")
    x.add_argument("--fingerprint", help="the root's sha256 fingerprint, from the operator (asked for if absent)")
    x.add_argument("--yes", action="store_true", help="accept the root fingerprint shown without asking")
    x.add_argument("--san", action="append", help="host name or IP peers use to reach this site (repeatable)")
    x.add_argument("--organization", help="CSR subject: organisation (O)")
    x.add_argument("--unit", help="CSR subject: organisational unit (OU)")
    x.add_argument("--country", help="CSR subject: two-letter country code (C)")
    x.add_argument("--state", help="CSR subject: state or province (ST)")
    x.add_argument("--locality", help="CSR subject: city (L)")
    x.add_argument("--email", help="CSR subject: contact e-mail address")
    x.add_argument("--new-key", action="store_true", help="generate a new TLS key instead of reusing the site's")
    cs.add_parser("sync", help="site: update the peer list from the authority's directory now")
    cs.add_parser("status", help="site: the authority joined, this site's certificate and its peers")
    p.set_defaults(fn=cmd_ca)

    p = sub.add_parser("federate", help="query a peer site")
    fs = p.add_subparsers(dest="fed_cmd", required=True)
    x = fs.add_parser("hello", help="check the mutually authenticated connection")
    x.add_argument("peer")
    x = fs.add_parser("sbom", help="fetch and verify a component's SBOM (prints CycloneDX)")
    x.add_argument("peer")
    x.add_argument("component")
    x.add_argument("--env", choices=["build", "operating"], default="build")
    x.add_argument("-o", "--output")
    x = fs.add_parser("get", help="GET any federation path on a peer")
    x.add_argument("peer")
    x.add_argument("path")
    x.add_argument("--unsigned", action="store_true")
    x = fs.add_parser("pull", help="fetch, verify, add to the local graph and keep refreshed")
    x.add_argument("peer")
    x.add_argument("component")
    x = fs.add_parser("drop", help="remove federated evidence from the local graph")
    x.add_argument("peer")
    x.add_argument("component")
    fs.add_parser("status", help="state of every federated subscription")
    p.set_defaults(fn=cmd_federate)

    p = sub.add_parser("adapter", help="adapters: build systems described in shareable definition files")
    ads = p.add_subparsers(dest="adapter_cmd", required=True)
    x = ads.add_parser("list", help="adapters usable on this site, or with --store those in the store")
    x.add_argument("--store", dest="store_listing", action="store_true", help="list the adapter store instead")
    x = ads.add_parser("show", help="print an adapter definition")
    x.add_argument("name")
    x = ads.add_parser("install", help="install an adapter from the store, or from a local .yaml file")
    x.add_argument("name", help="adapter name in the store, or path to a definition file")
    x.add_argument("--allow-commands", action="store_true", help="accept an adapter that runs programs on this machine")
    x.add_argument("--store", help="store to install from (URL or directory) instead of the configured one")
    x = ads.add_parser("remove", help="remove an installed adapter")
    x.add_argument("name")
    x = ads.add_parser("test", help="run an adapter once and print what it finds (changes nothing)")
    x.add_argument("name", help="adapter name, or path to a definition file being written")
    x.add_argument("--param", action="append", metavar="KEY=VALUE")
    x.add_argument("-n", "--limit", type=int, default=20)
    p.set_defaults(fn=cmd_adapter)

    p = sub.add_parser("service", help="run the daemon as a background service")
    ss = p.add_subparsers(dest="service_cmd", required=True)
    ss.add_parser("install")
    ss.add_parser("uninstall")
    p.set_defaults(fn=cmd_service)

    args = parser.parse_args(argv)
    args.fn(args)


if __name__ == "__main__":
    main()
