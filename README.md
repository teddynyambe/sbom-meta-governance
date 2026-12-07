# sbom-meta-governance

A daemon that keeps a knowledge graph of software build metadata current, and lets sites
exchange signed SBOM evidence with each other.

Install it on any machine that builds software, point it at the build environment, and it will:

- **watch the build environment** and record every component, its version and its runtime
  dependencies in an RDF knowledge graph;
- **watch the operating environment** (the image deployed to a target, or what is installed on
  the host) and report **drift**: components built at one version while another is deployed;
- **log every change** in plain terms (`bash 5.2.21 -> 5.2.37`) as it happens;
- **answer federated queries** from trusted peer sites with signed CycloneDX SBOMs, over
  mutually authenticated TLS 1.3;
- **ask peers** for the SBOM of components it depends on but does not build, verify the
  signature, and join the answer to the local graph, re-checking on a timer so a rebuild at the
  producer reaches the consumer without anyone asking again.

The graph viewer is a separate plug-in:
[sbom-meta-governance-ui](https://github.com/teddynyambe/sbom-meta-governance-ui).
A small build environment to try it with:
[sbom-governance-demo-build](https://github.com/teddynyambe/sbom-governance-demo-build).

## Quick start

```bash
git clone https://github.com/teddynyambe/sbom-meta-governance.git
cd sbom-meta-governance
make install            # creates .venv and installs the `smg` command
make ui                 # optional: the graph viewer plug-in
export PATH=$PWD/.venv/bin:$PATH

# Yocto build environment
smg init --site build-server --adapter yocto --build-dir ~/yocto/build --san build-server.example.org
# ...or any project described by an sbom-manifest.yaml
smg init --site laptop --adapter manifest --manifest ~/project/sbom-manifest.yaml

smg daemon              # run in this terminal, or: smg service install
```

Then, in another terminal:

```bash
smg status              # what the graph holds
smg changes -f          # follow changes as builds happen
smg show bash           # one component across environments
smg drift               # built version differs from deployed version
smg ui                  # open the graph viewer
```

Step-by-step instructions for a two-site setup are in [docs/INSTALL.md](docs/INSTALL.md), and a
demonstration script in [docs/DEMO.md](docs/DEMO.md).

## The experiment: change the bash version and watch both graphs

This needs both sites installed ([docs/INSTALL.md](docs/INSTALL.md)), including the demo layer
of step A4, which offers bash 5.2.37 beside 5.2.21. Do the steps in this order. Step 2 is the
experiment's input: without it, bitbake rebuilds the same version and nothing changes in
either graph.

**1. Open the observers.** On each site, in its own terminal:

```bash
smg changes -f          # leave running
```

Check the starting state on the laptop: `smg federate status` must say `fresh` (if it says
`unavailable`, see [Troubleshooting](docs/INSTALL.md#troubleshooting)), and `smg show bash`
shows 5.2.21.

**2. Change the version in the build configuration.** On the build server, edit
`conf/local.conf` in the Yocto build directory and add this line at the end:

```
PREFERRED_VERSION_bash = "5.2.37"
```

Confirm bitbake has picked it up before building:

```bash
cd ~/yocto && source oe-init-build-env build
grep PREFERRED_VERSION_bash conf/local.conf     # the line you added
bitbake -e bash | grep '^PV='                   # PV="5.2.37"
```

**3. Build.**

```bash
bitbake -c clean bash && bitbake bash
```

**4. Observe.**

| Where | What appears |
|---|---|
| Build server, `smg changes -f` | `uthp/build  bash 5.2.21 -> 5.2.37` |
| Build server, `smg drift` | bash built at 5.2.37, deployed at 5.2.21 |
| Laptop, `smg changes -f`, within 30 seconds | `peer/build-server/bash  bash 5.2.21 -> 5.2.37` |
| Laptop, `smg ui` | the project's dependency edge now ends at bash 5.2.37 |

**5. Put it back.** Delete the line from `conf/local.conf`, then repeat step 3. Both logs show
`bash 5.2.37 -> 5.2.21` and the drift disappears.

[docs/DEMO.md](docs/DEMO.md) has the longer script, including a local change on the laptop and
the access-control checks.

## How it works

```
 build environment ──┐                      ┌── smg status / changes / show / drift / query
 (Yocto pkgdata,     ├─ collectors ─► knowledge graph ─► local API ─┼── graph viewer plug-in (/ui/)
  sbom-manifest.yaml)│                (RDF, one named  (localhost)  └── export as Turtle
 operating env ──────┘                 graph per source)
 (image manifest,                            ▲   │
  installed version)                         │   ▼
                              federated SBOMs in   signed SBOMs out
                              (verified, then      (TLS 1.3, client certificate
                               joined to the graph) required, per-peer scopes)
```

**Collectors** check their environment every few seconds. The check is a cheap fingerprint
(file names, sizes and modification times), so an idle daemon does almost no work. When the
fingerprint changes and then holds still for one more check, the collector re-reads the
environment and replaces that source's facts in the graph.

**Sources.** Every collector reports up to two sources: `<name>/build` (what the workspace
produces now) and `<name>/operating` (what is deployed or installed). Evidence received from a
peer is a third kind, `peer/<site>/<component>`. Each source is its own named graph, so the
origin of every fact stays known.

**Vocabulary.** Facts use the SSC ontology shipped in `src/smg/ontology/ssc.ttl`
(`ssc:SoftwareComponent`, `ssc:dependsOn`, `ssc:includedIn`, `ssc:deployedOn`, ...) plus PROV-O
for origin. A component's IRI is derived from its name and version only, so two sites that see
the same component name it identically and a federated answer joins the local graph directly.

**Collectors included**

| Type | Build environment | Operating environment |
|---|---|---|
| `yocto` | `tmp*/pkgdata/<machine>/runtime-reverse` (rewritten by `bitbake <recipe>`) | the image's `.rootfs.manifest` under `deploy*/images/<machine>` |
| `manifest` | a project's `sbom-manifest.yaml` and its version file | the installed version file |

Adding a build system means adding one module under `src/smg/collectors/`.

## Federation

Each site generates its own identity with `smg init`: a TLS key and certificate, and a separate
Ed25519 key that signs evidence. Sites trust each other by exchanging **peer files**, which hold
only the public halves:

```bash
smg peer export -o my-site.peer.json         # give this file to the other site
smg peer add their-site.peer.json            # trust the other site's file
```

There is no shared certificate authority. A site accepts exactly the certificates it was given.

| What is checked | Where |
|---|---|
| The caller holds a certificate from a peer file (TLS 1.3, client certificate required) | producer, at the handshake |
| The caller's peer entry includes the scope the request needs (`sbom`, `build-details`) | producer, per request; otherwise HTTP 403 |
| The response's signature verifies under the signing key pinned for that peer | consumer, before anything enters the graph |
| How old the evidence is, from its issue time | consumer; reported as `fresh` or `stale` |

A response that fails verification is discarded and logged, and the last accepted answer is
kept. An unreachable peer is reported as `unavailable`, and the evidence already held stays in
the graph with its issue and receipt times.

```bash
smg federate hello build-server              # check the connection
smg federate sbom build-server bash          # fetch, verify and print a CycloneDX SBOM
smg federate pull build-server bash          # ...and add it to the graph, kept refreshed
smg federate status
```

A site initialised without `--san` or `--public-url` only asks: it opens no listening port.

## Commands

| Command | Purpose |
|---|---|
| `smg init` | write the configuration and create the site identity |
| `smg daemon` | run the daemon in the foreground |
| `smg service install` / `uninstall` | run it in the background (systemd user unit on Linux, launchd on macOS) |
| `smg status` | sources, component counts, drift, federation state |
| `smg changes [-f] [-n N]` | the change log; `-f` follows it live |
| `smg show <component>` | versions and dependencies of one component in every environment |
| `smg drift` | components whose built and deployed versions differ |
| `smg query '<SPARQL>'` | query the graph; prefixes `ssc:`, `dcterms:`, `prov:`, `rdfs:` are predefined |
| `smg export [-o file]` | the graph as Turtle |
| `smg peer export / add / list / remove` | manage trusted sites |
| `smg federate hello / sbom / pull / drop / status` | query a peer |
| `smg ui` | open the graph viewer (needs the UI plug-in) |

Example query, everything `uthp-hello` depends on, transitively, with versions:

```bash
smg query 'SELECT ?name ?version WHERE {
  ?c dcterms:title "uthp-hello" ; ssc:dependsOn+ ?d .
  ?d dcterms:title ?name ; ssc:hasVersion ?version } ORDER BY ?name'
```

## Configuration

`~/.config/smg/config.yaml` (override with `--config` or `SMG_CONFIG`):

```yaml
site: build-server                # the name peers know this site by
state_dir: ~/.local/share/smg     # graph, change log, identity, peer files
interval: 5                       # seconds between checks
api: {host: 127.0.0.1, port: 8750}
collectors:
  - type: yocto
    name: uthp
    build_dir: /home/me/yocto/build
    machine: uthp                 # optional when the build has one machine
    image: core-image-uthp        # optional when there is one image
    # exclude: '(-dbg|-dev|-doc|-src|-staticdev|-ptest)$|-locale-|^locale-base-'
  - type: manifest
    manifest: /home/me/project/sbom-manifest.yaml
federation:
  listen: {host: 0.0.0.0, port: 8453}
  public_url: https://build-server.example.org:8453   # empty: do not listen
  refresh: 30                     # seconds between re-queries of subscribed evidence
  timeout: 10                     # seconds before a peer is reported unavailable
  max_age: 86400                  # seconds after issue time when evidence is stale
```

## Plug-ins

A plug-in is a Python package with an entry point in the group `smg.plugins`. The daemon calls
it at start-up with the local API application:

```python
def register(app):
    app.add_static("/ui", Path(__file__).parent / "static")   # serve files
    app.route("GET", "/api/mine", lambda query, body: {...})  # or add an endpoint
```

## Scope and limits

- The daemon records and compares; it does not run an OWL reasoner or SHACL validation.
  Transitive questions are answered with SPARQL property paths (`ssc:dependsOn+`).
- Change detection is by polling (default every 5 seconds), not file-system events.
- The Yocto collector reads package data, so it sees a rebuilt package as soon as
  `do_packagedata` finishes; the image manifest only changes when the image is rebuilt.
- Debug, development, documentation and locale packages are left out of the build view by
  default unless they are in the image (see `exclude`).
- The local API has no authentication and binds to localhost. Do not expose it.

## Development

```bash
make test
```

## Licence

MIT. See [LICENSE](LICENSE).
