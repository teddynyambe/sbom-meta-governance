# The demonstration, stage by stage

This page explains what the demonstration is for, the terms it uses, and what each stage
shows. How to drive the stages from one terminal is in [README.md](README.md).

## The goal

Software for a heavy vehicle is built by several organisations. Each one builds part of it
and depends on parts built by the others. A Software Bill of Materials (SBOM) is usually a
file that one organisation exports once and sends to the next, and it is out of date as soon
as either side rebuilds.

The demonstration shows a different arrangement, which we call **SBOM lifecycle governance**:

1. **Each organisation keeps its own SBOM data, and keeps it current by itself.** A
   background program watches the build and records what was built. Nobody runs an export.
2. **Organisations ask each other for SBOMs over an authenticated connection**, and every
   answer is signed by the organisation that built the component.
3. **Trust is set up once, by a certificate authority**, and can be withdrawn.
4. **A change at a supplier never changes a consumer's software by itself.** It arrives as an
   offer, with any known vulnerability attached, and a person adopts or declines it. The
   decision is recorded with its reason.

Everything in the demonstration is real: the Yocto build, the bash releases, the
vulnerability (CVE-2022-3715), the certificates and the network connections. Only the two
vehicle applications are mock-ups, and they are small on purpose.

## The three sites

A **site** is one organisation's installation of the system. Each site has its own build,
its own data and its own identity. There is no central database.

| Site (pane) | Role | What it builds | What it needs from another site |
|---|---|---|---|
| `daily-server` (Daily-Server) | **Platform supplier** | The vehicle computer's operating system image, with Yocto: bash, openssl, python3-can and the rest of the image's packages | Nothing |
| `kali-demo` (Kali-Demo) | **Telematics supplier** | `libj1939dec`, a C library that decodes J1939 engine messages, and `telematics-agent`, a Python program that reads them off the CAN bus | bash and python3-can from the platform supplier |
| `mac` (Mac) | **Fleet integrator** | `ota-agent`, a C program that installs over-the-air updates on the vehicle | bash and openssl from the platform supplier; `telematics-agent` from the telematics supplier |

Daily-Server also hosts the certificate authority. The fourth pane, **CA-Log**, shows the
authority's log, so every enrolment and refusal can be seen as it happens.

```
              platform supplier (daily-server)
              Yocto image: bash, openssl, python3-can
                    ▲                    ▲
        bash,       │                    │  bash, openssl
        python3-can │                    │
                    │                    │
   telematics supplier (kali-demo) ◄── fleet integrator (mac)
   libj1939dec, telematics-agent        ota-agent
                          telematics-agent
```

An arrow means "depends on". Every arrow crosses from one organisation to another, and each
one is answered by a signed SBOM.

## Terms

### The parts of the system

| Term | Meaning |
|---|---|
| **smg** | The command-line program of the system (SBOM meta governance). Every command typed in the demonstration starts with `smg`. |
| **Daemon** | The background program at each site, started with `smg service install`. It does three jobs: it watches the site's builds, it answers other sites' requests, and it asks other sites for what this site depends on. On the Mac it runs under launchd; on Linux under systemd. |
| **Watcher** | The part of the daemon that looks at a build environment every 5 seconds and records what changed. It is not told about a build: it notices the build's output. What it watches, and how, is set by the adapter configuration. |
| **Adapter** | The description of how to read one kind of build system: where that build system keeps its facts, and how to find each component's name, version and dependencies in them. The demonstration uses three: `yocto`, `manifest` and `python-requirements`. |
| **Adapter configuration** | The list of adapters a site was given with `smg init`, kept in `~/.config/smg/config.yaml`. This list *is* the watcher's instructions. One adapter per build system; several adapters can be **chained** so that a build made of several build systems is reported as one. |
| **Manifest** | A small file, `sbom-manifest.yaml`, that a project keeps beside its code. It names the component, the file its version is in, what `make` produces, where it is installed, and its dependencies. A dependency marked `from: daily-server` is built at another site, and the daemon will ask that site for it. |
| **Build environment** | Where a component is built. The watcher records the version that was last built. |
| **Operating environment** | Where a component is installed and runs. The watcher records the version that is installed. |
| **Drift** | The built version and the installed version of a component differ. Shown by `smg drift`. |
| **Knowledge graph** | Each site's store of facts: components, versions, dependencies, where each fact came from, vulnerabilities. It follows a published vocabulary (an ontology), so it can be queried precisely with `smg query`. It is drawn by the graph viewer. |
| **Graph viewer** | A web page served by the site's daemon (`smg ui`) that draws the knowledge graph and has a panel for decisions. |

### Trust

| Term | Meaning |
|---|---|
| **Certificate** | A file that states "this public key belongs to site X", signed by whoever vouches for it. Sites present certificates to each other when they connect. |
| **Self-signed certificate** | A certificate a site made for itself. Nobody vouches for it. Every site starts with one after `smg init`. |
| **Certificate authority (CA)** | The service that vouches for sites. It holds the **root key**, signs each site's certificate with it, and publishes the directory. In the demonstration it runs in a Docker container on Daily-Server. Called "the authority" below. |
| **Root certificate, root of trust** | The authority's own certificate. A site that holds it can check any other site's certificate: if the certificate was signed by the root key, the authority vouched for it. |
| **Fingerprint** | The SHA-256 digest of the root certificate: 64 hexadecimal characters. It identifies the root exactly. A site is given the fingerprint by a channel it already trusts (a phone call, a signed email) and compares it with the root it is shown over the network. If they differ, someone is impersonating the authority, and the site sends nothing. |
| **Enrolment token (one-time token)** | A random string the authority's operator creates for one named site. It works once, for 24 hours, and only for that site name. It proves to the authority that the request comes from the organisation the operator meant to admit. The authority keeps only a hash of it. |
| **Certificate signing request (CSR)** | What a site sends to the authority to join: its public key, its name and its organisation's details, signed with its private key. The private key never leaves the site. The authority answers with a signed certificate. |
| **Joining / enrolment** | `smg ca join`: check the fingerprint, send the CSR with the token, install the certificate that comes back. |
| **Directory** | The authority's list of enrolled sites, with each site's address, certificate and signing key, and whether it has been revoked. Every site's daemon reads it once a minute. |
| **Peer** | Another site that this site will talk to. Peers come from the directory; no peer file is copied by hand. |
| **Mutual TLS** | An encrypted connection in which *both* ends present a certificate and each checks the other's. A site accepts a connection only from a certificate that chains to the root and is listed in the directory. |
| **Signing key** | A second key each site holds, used to sign the SBOMs it gives out. The directory publishes the public half, so anyone can check that an SBOM really came from the site named in it. |
| **Revocation** | The operator marks a site as revoked in the directory. Within a minute the other sites stop treating it as a peer. |
| **Standing** | What the authority's directory says about this site's certificate now: `VALID`, `REVOKED` and so on. Shown by `smg ca status`. A certificate file cannot show a revocation, so the directory is asked. |

### Exchange between sites

| Term | Meaning |
|---|---|
| **Federation** | Sites asking each other for SBOMs, each keeping its own data. `smg federate status` lists what this site has received. |
| **Signed SBOM** | The answer to a request: a CycloneDX document for one component and its dependencies, signed by the site that built it. The receiver checks the signature before using it. |
| **Refresh** | Each daemon asks again every 30 seconds for the components it depends on, so a rebuild at a supplier is noticed without anyone asking. |
| **Offer** | A supplier now builds a version different from the one this site uses. The site's dependency does not change. The new version is shown as an offer, with the vulnerabilities the supplier's build reported for it. |
| **Adopt / decline** | The decision a person makes about an offer. Adopt: this site now depends on the offered version. Decline: it keeps what it has, and the reason and time are recorded. |
| **CVE** | An entry in the public list of known vulnerabilities. The demonstration uses CVE-2022-3715, a real flaw in bash 5.1 (severity High, CVSS 7.8). |
| **cve-check** | A step in the Yocto build that compares each package with the public vulnerability list and reports what is unpatched. The Yocto adapter reads its reports. |

### The vehicle applications

| Term | Meaning |
|---|---|
| **OTA (over-the-air) update** | Installing new software on a vehicle remotely. |
| **A/B slots** | The vehicle keeps two copies of the software. An update is installed into the copy that is not running, and the vehicle switches to it only if it proves healthy. Otherwise the running copy is kept: that is the **rollback**. |
| **Hook** | A bash script the OTA agent runs before and after installing. This is why the fleet integrator cares which bash is on the vehicle. |
| **J1939, EEC1** | J1939 is the message standard on heavy-vehicle CAN buses. EEC1 is its engine message, carrying engine speed and torque. |

## Before the stages

`00a-check` confirms that every pane can be reached and has the tools the installation needs.
It changes nothing. `00b-reset` removes the system from all three sites, including the
authority and its root key, so that the recording starts from nothing. The Yocto build is
kept.

## Stage 1: installation

**Point:** the same software is installed at every organisation. There is no special server
edition.

1. Clone the governance system on all three sites, at the same time.
2. `make install` creates a Python virtual environment that holds the `smg` command.
3. `make ui` adds the graph viewer.
4. The Mac and Kali clone the demo applications, build them and run them once.
   - Mac: `ota-agent` applies a signed update to a mock vehicle. The output ends `ACTIVE slot a`.
   - Kali: `telematics-agent` decodes a recorded bus log and reports `EEC1 messages 601`.
5. `make install` installs each application under `~/.local`. From here each site has a build
   environment (the source directory) and an operating environment (`~/.local`).

**At the end:** the software is present but knows nothing. No site has an identity or data.

## Stage 2: build environments

**Point:** a site is told once what it builds. After that it watches by itself.

`smg init` is typed on all three sites at the same time. Its switches are the adapter
configuration:

| Switch | Meaning |
|---|---|
| `--site` | The site's name. It becomes the name in its certificate. |
| `--san` | The network name other sites use to reach this site. The Mac is given none: it asks other sites and does not need to be reached. |
| `--name` | A name for the build environment. |
| `--adapter` | Which adapter reads the build. Repeating it chains adapters. |
| `--build-dir`, `--machine`, `--image`, `--manifest`, `--param` | What the chosen adapter needs to know: where the build is. |

What each site is given:

- **Daily-Server:** one adapter, `yocto`, pointed at the Yocto build directory, the machine
  (`uthp`) and the image (`core-image-uthp`). It reads Yocto's own package data and cve-check
  reports.
- **Kali-Demo:** a chain of three adapters reported as one build environment. A `manifest`
  adapter for the C library, a `manifest` adapter for the Python agent, and a
  `python-requirements` adapter that reads the pinned versions in `requirements.txt`.
- **Mac:** one `manifest` adapter for the OTA agent.

`smg init` also creates the site's identity: a key and a self-signed certificate.

Then `smg service install` starts the daemon on each site, and `smg status` shows that each
watcher has read its build into the knowledge graph.

The last step, `smg show`, shows what each site builds. On the Mac, `ota-agent` lists bash,
openssl and telematics-agent as dependencies **with no version**. Those are built elsewhere,
and nobody has been asked yet, because the sites do not trust each other yet.

**At the end:** three sites, each with a watched build and a graph, and no connection between
them.

## Stage 3: authority

**Point:** one root of trust for the whole federation.

1. Daily-Server starts the authority in a Docker container. `SMG_CA_SANS` lists every name
   and address a site may use to reach it; these go into the authority's own certificate.
   The root key and root certificate are created on this first start.
2. The CA-Log pane starts following the authority's log and keeps doing so for the rest of
   the demonstration.
3. `smg ca root` prints the root's **fingerprint**. The director keeps it for the next stage.
   In practice the operator gives this fingerprint to each site's administrator directly.
4. The Mac and Kali each fetch the root over the network and print its fingerprint. Both show
   the same 64 characters as the operator's screen. This is the comparison every site makes
   before joining. The log records each connection.

**At the end:** the authority is running with an empty directory. No site has joined.

## Stage 4: enrolment

**Point:** a site joins with a one-time token and a fingerprint, its private key never leaves
it, and peers are learned from the directory.

Watch the CA-Log pane throughout this stage.

1. **Tokens.** The operator creates one enrolment token per site name. The log shows `TOKEN`
   three times. Each token works once, for 24 hours, for that name only. The operator passes
   each site its token and the root fingerprint.
2. **A refusal.** Kali tries to join with a token it made up. The fingerprint matches, so the
   request is sent, and the authority refuses it. The log shows `CSR` then `REFUSED`. Knowing
   the authority's address is not enough to join.
3. **Three sites join at the same time.** Each runs `smg ca join` with the authority's
   address, its token and the fingerprint. What happens, in order:
   1. The site fetches the root certificate and compares its fingerprint with the one given.
      On a mismatch it stops.
   2. It builds a CSR. `--organization`, `--unit`, `--country` and the rest become the
      subject of the certificate; `--san` is the name peers reach it by.
   3. The authority checks the token, checks the CSR is signed by the key it carries and
      names the site the token was made for, signs a certificate valid for one year, and adds
      the site to the directory.
   4. The site installs the certificate and the root.

   The log shows `CSR`, `ENROLLED` and `JOINED` for each site.
4. **Peers from the directory.** `smg ca status` on each site shows the authority, the site's
   own certificate with its standing (`VALID`), and the other two sites as peers "trusted
   through authority". No file was copied between sites.
5. **A fact of this network.** The campus Wi-Fi drops TLS connections from the Mac to
   Daily-Server, so the Mac reaches it through an SSH tunnel. `smg peer set` overrides only
   the address; the peer's certificate still comes from the directory.
6. **Mutual TLS.** `smg federate hello` opens a connection to a peer. Both ends present a
   certificate that chains to the root and is in the directory. The answer names the caller
   as the other end identified it.

**At the end:** three sites that can authenticate each other.

## Stage 5: federation

**Point:** once sites trust each other, SBOMs move without anyone asking, and each one is
signed.

1. `smg federate status` on the Mac and on Kali. Every dependency marked `from:` in a
   manifest is listed as `fresh`, with the version in use here and what the producer builds.
   Nobody requested these: each daemon asked as soon as it had a peer to ask.
2. `smg federate sbom kali-demo telematics-agent` shows what actually travels: a CycloneDX
   document, signed by Kali. The word `ACCEPTED` means the signature was checked against
   Kali's signing key from the directory.
3. A query on the Mac's graph now returns versions for bash, openssl and telematics-agent.
   The blanks from stage 2 were filled in from two other organisations.
4. `smg offers` prints `No offers` on both consumers. Each uses exactly what its supplier
   builds. This is the baseline for the next stages.
5. The graph viewer opens on the Mac. Searching for `ota-agent` shows solid edges to bash and
   openssl (from Daily-Server) and to telematics-agent (from Kali), and on to libj1939dec.

**At the end:** every site's graph extends across organisational boundaries, with the origin
of every fact recorded.

## Stage 6: an upgrade, adopted

**Point:** a supplier's rebuild is noticed by itself, and becomes an offer, not a change.

1. On Daily-Server, one line in the Yocto configuration moves bash from 5.2.21 to 5.2.37,
   and `bitbake` rebuilds the package. **Nothing is told to smg.**
2. Daily-Server's watcher saw the build. `smg changes` shows `5.2.21 -> 5.2.37`, and
   `smg drift` shows that the image deployed on devices still has 5.2.21.
3. Within the refresh interval, `smg offers` on the Mac and on Kali shows
   "daily-server now builds bash 5.2.37". Their dependency is still 5.2.21.
4. In the graph viewer the solid edge still leads to bash 5.2.21. A dashed green edge leads
   to a hollow node, bash 5.2.37 (offered), and the Decisions panel lists it.
5. A person at each site decides. Both run `smg adopt bash`. Only now does each site's
   component depend on 5.2.37.

**At the end:** the supplier and both consumers are on bash 5.2.37, by two recorded decisions.

## Stage 7: a vulnerable version, declined

**Point:** the vulnerability travels with the offer, so the person deciding sees it before
anything changes.

1. Daily-Server moves bash to release 5.1 and rebuilds. Yocto's cve-check runs as part of the
   build and reports CVE-2022-3715 as unpatched.
2. Daily-Server's watcher recorded both facts: `smg changes` shows the new version, and
   `smg vulns bash` shows the CVE with its severity.
3. Both consumers are offered bash 5.1, and the offer carries the CVE. They still depend on
   5.2.37.
4. **The Mac declines on the command line**, with its reason: this bash would run the OTA
   agent's install hooks.
5. **Kali declines in the graph viewer.** In the viewer, the offered node bash 5.1 is joined
   to a red diamond, CVE-2022-3715, through a small "match" node. This is how the vocabulary
   records it: a component is never linked straight to a vulnerability. The link is a match
   record of its own, which says how the match was made and what its status is, so a false
   match can be corrected without losing the record. Press Decline and give a reason.
6. `smg offers` and `smg show bash` on both sites: still on 5.2.37, the offer of 5.1 marked
   declined with reason and time, and the vulnerability present in the graph as evidence
   about a version the site does not use.

**At the end:** the supplier builds a vulnerable bash, and both consumers have refused it on
record.

## Stage 8: a local change

**Point:** the same watching works for a site's own code, a consumer sees its supplier's
change, and the OTA agent shows what the supply chain is protecting.

1. On Kali, the library's version file is changed to 1.1.0 and `make` rebuilds. Nothing is
   told to smg.
2. Kali's watcher logged the change, and `smg drift` shows drift: built 1.1.0, installed
   1.0.0.
3. On the Mac, a query shows that the telematics agent is now built on libj1939dec 1.1.0.
   The Mac did not ask: its copy of the agent's SBOM was refreshed.
4. Kali runs `make install`. `smg drift` prints `No drift`.
5. On the Mac, `make run-tampered` applies an update whose payload was changed after it was
   signed. The OTA agent prints `REFUSED`: the payload's digest no longer matches the signed
   manifest.
6. `make run-unhealthy` applies a correctly signed update whose health check fails. The bash
   hook exits with an error and the agent prints `ROLLED BACK`: the vehicle keeps the slot it
   was running. This hook is why the Mac declined a bash with a known vulnerability.

**At the end:** Kali's library is at 1.1.0, built and installed.

## Stage 9: closing the loop

**Point:** a supplier can answer a decline with a fix, and trust can be withdrawn.

1. Daily-Server builds bash 5.2.37 again, the release without the vulnerability.
2. Nobody at the consumers does anything. `smg federate status` shows bash as `fresh`,
   `5.2.37`, `same`: the supplier builds what they use, and nothing waits for a decision.
3. The authority's operator revokes the telematics supplier: `smg ca revoke kali-demo`. The
   log shows `REVOKED`.
4. Within a minute, from the directory:
   - On Kali, `smg ca status` shows its standing as `REVOKED`. Its certificate file has not
     changed.
   - On the Mac, Kali is gone from the peers, and `smg federate hello kali-demo` answers
     `unknown_peer`.
5. `smg federate status` on the Mac shows `telematics-agent` as `unknown_peer`, still at
   0.1.0. What was received before the revocation stays in the graph with its origin and
   issue time, and is no longer refreshed. The dependencies on the platform supplier are
   untouched.

**At the end:** two sites remain in the federation. The third still runs, and nobody accepts
its requests or its answers.

## What the nine stages add up to

| Claim | Shown in |
|---|---|
| SBOM data is kept current by watching the build, not by exporting | 2, 6, 7, 8 |
| One adapter per build system, and adapters chain | 2 |
| Trust is set up once by an authority, with a fingerprint and a one-time token | 3, 4 |
| A request without a valid token is refused | 4 |
| SBOMs are exchanged without being asked for, and each is signed by its builder | 5 |
| A supplier's change is an offer; a person adopts or declines it | 6, 7 |
| A vulnerability reaches the person deciding before the software changes | 7 |
| Built and installed versions are compared (drift) | 6, 8 |
| A supplier's fix resolves the offer without action by consumers | 9 |
| Trust can be withdrawn, and evidence already received is kept | 9 |
