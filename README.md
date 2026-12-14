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
  signature, and join the answer to the local graph, re-checking on a timer;
- **keep the consumer in control**: when a producer starts building a different version, the
  consumer's graph shows it as an *offer* beside the version in use, and a person adopts or
  declines it. Nothing the consumer depends on changes by itself;
- **carry vulnerability reports** from the producer's build (Yocto `cve-check`) through the
  federated SBOM, so the consumer sees a CVE on an offered version before deciding.

- **read any build system through adapters**: an adapter is a YAML definition file, not code;
  several adapters chain into one build environment (C + Python, Node.js + system packages),
  and definitions are shared through a store;
- **work under one root of trust** when you want it: a certificate authority service (a Docker
  container) signs each site's certificate from a CSR and publishes a directory of sites, so
  no peer files are copied by hand.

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
# ...or another build system, through an adapter definition (smg adapter list)
smg init --site laptop --adapter npm --param dir=~/src/webshop --name webshop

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

## Documentation

| Guide | What it covers |
|---|---|
| [docs/INSTALL.md](docs/INSTALL.md) | two sites, step by step: a Yocto producer and a laptop consumer |
| [docs/DEMO.md](docs/DEMO.md) | the demonstration script, with expected output |
| [demo/README.md](demo/README.md) | the demo director: runs the demonstration on three sites from one terminal, for recording |
| [docs/THIRD-SITE.md](docs/THIRD-SITE.md) | a third site that both asks and answers, with a C + Python build |
| [docs/ADAPTERS.md](docs/ADAPTERS.md) | adapters: using, chaining, writing and sharing them |
| [docs/CA.md](docs/CA.md) | the certificate authority: one root of trust, enrolment, directory, logs |

## The experiment: the producer changes bash, the consumer decides

This needs both sites installed ([docs/INSTALL.md](docs/INSTALL.md)), including the demo layer
of step A4, which adds bash 5.2.37 and bash 5.1 beside the 5.2.21 of Yocto scarthgap. The full
script with expected output is [docs/DEMO.md](docs/DEMO.md); this is the short form.

**1. Open the observers.** On each site: `smg changes -f`. On the consumer also `smg ui`, and
check that `smg federate status` says `fresh`.

**2. Change the version in the producer's build configuration.** This is the experiment's
input: without it bitbake rebuilds the same version and nothing changes. In `conf/local.conf`
of the Yocto build directory:

```
PREFERRED_VERSION_bash = "5.2.37"
```

**3. Check and build.**

```bash
bitbake -e bash | grep '^PV='            # PV="5.2.37"
bitbake -c clean bash && bitbake bash
```

**4. Observe.** The producer logs `bash 5.2.21 -> 5.2.37`. Within 30 seconds the consumer logs
`build-server now builds bash 5.2.37; in use here: 5.2.21 (not adopted)`. In its viewer the
dependency on 5.2.21 is unchanged and 5.2.37 hangs beside it on a green dashed edge.

**5. Decide.** On the consumer: `smg adopt bash` (or the **Adopt** button). The dependency
moves to 5.2.37.

**6. Repeat with a vulnerable version.** Set the line to `PREFERRED_VERSION_bash = "5.1"` and
repeat step 3. Yocto's `cve-check` reports the real CVE-2022-3715 (High, 7.8) for bash 5.1;
the consumer's offer shows it with a red badge. Decline it:

```bash
smg decline bash --reason "CVE-2022-3715 is unpatched in 5.1"
```

**7. Put it back.** Delete the line from `conf/local.conf`, repeat step 3, and `smg adopt bash`
on the consumer.

## How it works

```
 build environment ──┐                      ┌── smg status / changes / show / drift / query
 (Yocto pkgdata,     ├─ adapters ───► knowledge graph ─► local API ─┼── graph viewer plug-in (/ui/)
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

**Adapters.** A collector reads its environment through an *adapter*. Most adapters are a
YAML definition file, not code, so a new build system is supported by writing a file; several
adapters can be chained into one build environment; and definitions are shared through a
store. See [docs/ADAPTERS.md](docs/ADAPTERS.md).

| Adapter | Kind | Build environment | Operating environment | Vulnerabilities |
|---|---|---|---|---|
| `yocto` | built in | `tmp*/pkgdata/<machine>/runtime-reverse` (rewritten by `bitbake <recipe>`) | the image's `.rootfs.manifest` under `deploy*/images/<machine>` | `tmp*/deploy/cve/<recipe>_cve.json`, written by `cve-check` |
| `manifest` | built in | a project's `sbom-manifest.yaml` and its version file | the installed version file | none of its own; received from peers |
| `npm` | definition | `package-lock.json` | | |
| `python-requirements` | definition | pinned lines of `requirements.txt` | | |
| `dpkg` | definition | | packages installed on the host | |
| `cyclonedx` | definition | a CycloneDX JSON SBOM written by any build tool | | |

**Vulnerabilities.** A report is never a direct edge from component to CVE. It is an
`ssc:ComponentVulnerabilityMatch` that points at both, with the match method and a VEX status.
Reports taken from `cve-check` are entries the build marked Unpatched for the version being
built; their status is `ssc:UnderInvestigation`, because nobody has analysed exploitability.
In a federated SBOM they travel as CycloneDX `vulnerabilities` with `analysis.state: in_triage`.


## Federation

Each site generates its own identity with `smg init`: a TLS key and certificate, and a separate
Ed25519 key that signs evidence. Sites trust each other by exchanging **peer files**, which hold
only the public halves:

```bash
smg peer export -o my-site.peer.json         # give this file to the other site
smg peer add their-site.peer.json            # trust the other site's file
```

Used this way there is no certificate authority: a site accepts exactly the certificates it
was given. The alternative, one root of trust for all sites, is described below. Either way:

```bash
smg identity                 # this site's certificate and signing key; where the private keys are
smg peer show their-site     # the certificate and signing key held for a peer
```

| What is checked | Where |
|---|---|
| The caller holds a certificate from a peer file, or one signed by the authority's root and listed in its directory (TLS 1.3, client certificate required) | producer, at the handshake |
| The caller's peer entry includes the scope the request needs (`sbom`, `build-details`) | producer, per request; otherwise HTTP 403 |
| The response's signature verifies under the signing key pinned for that peer | consumer, before anything enters the graph |
| How old the evidence is, from its issue time | consumer; reported as `fresh` or `stale` |

### One root of trust (optional)

Exchanging peer files by hand suits two or three sites. For more, run the certificate
authority service (a Docker container):

```bash
# on the authority's host
SMG_CA_SANS="ca.example.org" docker compose -f ca/docker-compose.yml up -d --build
docker compose -f ca/docker-compose.yml exec ca smg ca token laptop      # one-time token for a site
docker compose -f ca/docker-compose.yml logs -f --no-log-prefix ca       # CSRs, issued certificates, joins

# on the site
smg ca join https://ca.example.org:8455 --token <token> --fingerprint <root sha256> \
    --organization "Example Org" --country US
smg ca status
```

Each site sends a CSR and receives a certificate signed by one root, and every site's daemon
takes its peer list from the authority's directory, so no files are copied.
`smg ca revoke <site>` un-enrols a site. Hand-added peers keep working beside directory
peers. See [docs/CA.md](docs/CA.md).

### Offers: learning of a new version is not adopting it

The consumer records which version of each federated component it uses. The first answer it
ever receives is that starting point. From then on:

| The producer answers with | The consumer's graph |
|---|---|
| the version in use | evidence refreshed; nothing else changes |
| any other version | kept as an offer (`offer/<site>/<component>`), with the vulnerabilities the producer reported for it; the consumer's dependency edges stay on the version in use |

```bash
smg offers                              # what is waiting for a decision
smg adopt bash                          # use the offered version; dependents now point at it
smg decline bash --reason "CVE-..."     # stay; the offer remains visible, marked declined
```

Adopting and declining are logged with time and reason and written into the graph. If the
producer returns to the version in use, the offer is withdrawn.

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
| `smg vulns [component] [--min high]` | vulnerability reports in the graph, worst first |
| `smg offers` | versions peers build that this site has not adopted |
| `smg adopt <component>` / `smg decline <component> --reason "..."` | decide on an offer |
| `smg query '<SPARQL>'` | query the graph; prefixes `ssc:`, `dcterms:`, `prov:`, `rdfs:` are predefined |
| `smg export [-o file]` | the graph as Turtle |
| `smg adapter list [--store] / show / install / remove / test` | adapters: build systems described in shareable definition files |
| `smg identity [--pem] [--private]` | this site's certificate and keys: what is shared and what is not |
| `smg peer export / add / list / show / set / remove` | manage trusted sites; `show` prints the certificate held for a peer |
| `smg ca join / status / sync` | site: get a certificate from a certificate authority and take peers from its directory |
| `smg ca init / serve / token / sites / revoke / root` | authority: run the root of trust (see [docs/CA.md](docs/CA.md)) |
| `smg federate hello / sbom / pull / drop / status` | query a peer |
| `smg ui` | open the graph viewer (needs the UI plug-in) |

Example query, everything `ota-agent` depends on, transitively, with versions:

```bash
smg query 'SELECT ?name ?version WHERE {
  ?c dcterms:title "ota-agent" ; ssc:dependsOn+ ?d .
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
  - adapter: yocto              # `type:` is accepted as an older spelling
    name: yocto
    build_dir: /home/me/yocto/build
    machine: qemuarm64            # optional when the build has one machine
    image: core-image-minimal     # optional when there is one image
    # exclude: '(-dbg|-dev|-doc|-src|-staticdev|-ptest)$|-locale-|^locale-base-'
  - adapter: manifest
    manifest: /home/me/project/sbom-manifest.yaml
  - name: appliance               # several adapters, one build environment
    chain:
      - {adapter: manifest, manifest: /home/me/appliance/sbom-manifest.yaml}
      - {adapter: npm, dir: /home/me/appliance/frontend}
      - {adapter: dpkg}
adapters:
  store: https://raw.githubusercontent.com/teddynyambe/sbom-meta-governance/main/src/smg/adapters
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
- Vulnerability data is whatever the build reports. The daemon does not query the NVD itself,
  and a Yocto build without `cve-check` yields no reports.
- An offer is the producer's current build. Once the producer has moved on, the evidence for
  the version in use is the last answer received for it and is no longer refreshed.
- Adapter definitions report components, versions and dependencies only, and the adapter
  store has no signatures (see [docs/ADAPTERS.md](docs/ADAPTERS.md)).
- Change detection is by polling (default every 5 seconds), not file-system events.
- The Yocto collector reads package data, so it sees a rebuilt package as soon as
  `do_packagedata` finishes; the image manifest only changes when the image is rebuilt.
- Debug, development, documentation and locale packages are left out of the build view by
  default unless they are in the image (see `exclude`).
- The certificate authority keeps its root key online, revokes by directory (no CRL or OCSP)
  and does not renew certificates automatically (see [docs/CA.md](docs/CA.md)).
- The local API has no authentication and binds to localhost. Do not expose it.

## Development

```bash
make test
```

## Licence

MIT. See [LICENSE](LICENSE).
