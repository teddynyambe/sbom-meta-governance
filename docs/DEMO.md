# Demonstration script

Prerequisite: both sites installed as described in [INSTALL.md](INSTALL.md), including the demo
layer on Site A (step A4) and `cve-check` enabled in the Yocto build.

To run the demonstration on three sites from one terminal, for recording, see the demo
director: [demo/README.md](../demo/README.md).

The sites play three roles from heavy-vehicle software:

| Site | Role | Builds | Gets from another site |
|---|---|---|---|
| A | platform supplier | the vehicle computer's OS image with Yocto (bash, openssl, python3-can, ...) | nothing |
| B | fleet integrator | `ota-agent`, a mock over-the-air update agent whose install hooks run in bash | bash and openssl from A; `telematics-agent` from C |
| C | telematics supplier (Parts 4 to 6) | `libj1939dec` (C) and `telematics-agent` (Python), which reads J1939 EEC1 off a CAN bus | bash and python3-can from A |

Site A (the producer) builds bash with Yocto. Site B (the consumer) builds `ota-agent`, whose
hooks run in that bash, and gets bash's SBOM from Site A by federated query. The picture of
all three is in the
[demo project's README](https://github.com/teddynyambe/sbom-governance-demo-build#how-the-three-build-environments-depend-on-each-other).

The demonstration shows:

1. A version change at the producer is recorded in the producer's graph as soon as bitbake has
   packaged it, together with drift against the deployed image.
2. The consumer **learns** of the new version on its next federated query, but its graph keeps
   depending on the version it uses. The new version appears beside it as an *offer*: a hollow
   node with a green dashed outline, reached by a green dashed edge.
3. If the producer's build reports a vulnerability for the new version, the report travels
   with the SBOM and is shown on the offer, so the consumer sees it before deciding.
4. A person at the consumer **adopts** or **declines** the offer. Only adopting changes what
   the consumer's component depends on.

The script has six parts. Parts 1 and 2 need only the two sites; the others say what they need.

| Part | Shows | Needs |
|---|---|---|
| 1 | bash 5.2.21 → 5.2.37: an offer with no vulnerability reported, adopted | two sites |
| 2 | bash 5.2.37 → 5.1: an offer carrying CVE-2022-3715 (High, CVSS 7.8), declined | two sites, `cve-check` |
| 3 | the certificates and keys behind the exchange | two sites |
| 4 | one root of trust: a site enrols with the certificate authority, watched live | the authority ([CA.md](CA.md)) |
| 5 | adapters: one build environment made of C and Python, watched by a chain | a third site ([THIRD-SITE.md](THIRD-SITE.md)) |
| 6 | removing a site from the federation | the authority |

CVE-2022-3715 is real. The NVD lists it for bash 5.1 before patch 8, and the layer's
`bash_5.1.bb` builds the unpatched 5.1 release, so Yocto's own `cve-check` reports it as
Unpatched. Nothing about the vulnerability is simulated. (Moving from 5.2.37 to 5.1 is a move
to an older release. No bash release newer than 5.2.21 has a CVE in the NVD, so an upgrade
cannot show a real one.)

## Set up the windows

**Terminal 1, Site A** and **Terminal 2, Site B:** follow the change log.

```bash
smg changes -f
```

**Terminal on the authority's host, for Parts 4 and 6:**
`docker compose -f ca/docker-compose.yml logs -f --tail 20 ca`.

**Browser, Site B:** `smg ui`. For Site A's graph, run
`ssh -L 8760:localhost:8750 build-server.example.org` and open
`http://localhost:8760/ui/?focus=bash`.

Starting state:

```bash
# Site A: conf/local.conf has no PREFERRED_VERSION_bash line
smg show bash            # 5.2.21 in the build and operating environments

# Site B
smg federate status      # fresh, in use here 5.2.21, producer builds: same
smg offers               # No offers
```

## Part 1: an upgrade the consumer adopts

**Terminal 3, Site A.** Change the version in the build configuration, check, then build.
Without the first line bitbake rebuilds the same version and nothing changes anywhere.

```bash
cd ~/yocto && source oe-init-build-env build
echo 'PREFERRED_VERSION_bash = "5.2.37"' >> conf/local.conf     # or edit the file
bitbake -e bash | grep '^PV='                                   # PV="5.2.37"
bitbake -c clean bash && bitbake bash
```

The `clean` makes bitbake re-install the package data when the version being switched to has
been built before. It keeps the shared-state cache, so the rebuild takes seconds.

**Site A** records the change and the drift:

```
yocto/build     bash 5.2.21 -> 5.2.37
```
```bash
smg drift        # bash   built 5.2.37   deployed 5.2.21
```

**Site B**, within the refresh interval (30 seconds), records an offer and nothing else:

```
offer/build-server/bash    build-server now builds bash 5.2.37; in use here: 5.2.21 (not adopted)
```
```bash
smg offers
# build-server builds bash 5.2.37; this site uses 5.2.21.
#   vulnerabilities reported for 5.2.37: none reported
#   vulnerabilities reported for 5.2.21 (in use): none reported
#   decide:  smg adopt bash   or   smg decline bash --reason "..."

smg show bash
# from peer, in use        5.2.21   peer/build-server/bash
# from peer, not adopted   5.2.37   offer/build-server/bash
```

In Site B's viewer, `ota-agent` still has its solid edge to bash 5.2.21. A green dashed edge
labelled *available, not adopted* leads to a hollow node, bash 5.2.37 (offered). The
**Decisions** panel lists the offer with **Adopt** and **Decline** buttons.

The graph itself says the same thing:

```bash
smg query 'SELECT ?version WHERE {
  ?c dcterms:title "ota-agent" ; ssc:dependsOn ?b .
  ?b dcterms:title "bash" ; ssc:hasVersion ?version }'
# 5.2.21
```

Adopt it, with the button or:

```bash
smg adopt bash
# Adopted bash 5.2.37 from build-server (was 5.2.21). Dependents in the graph now point at 5.2.37.
```

The dashed branch becomes the solid dependency, and the query above now answers 5.2.37.

## Part 2: a version with a severe CVE, which the consumer declines

**Site A.** Change the line in `conf/local.conf` to the vulnerable release and build:

```bash
sed -i 's/^PREFERRED_VERSION_bash.*/PREFERRED_VERSION_bash = "5.1"/' conf/local.conf
bitbake -e bash | grep '^PV='                                   # PV="5.1"
bitbake -c clean bash && bitbake bash
```

bitbake itself prints `WARNING: bash-5.1-r0 do_cve_check: Found unpatched CVE (CVE-2022-3715)`.

**Site A** records the version and the vulnerability:

```
yocto/build     bash 5.2.37 -> 5.1
yocto/build     bash 5.1: vulnerability CVE-2022-3715 (high 7.8)
```
```bash
smg vulns bash
# CVE-2022-3715  high  7.8  bash  5.1  build  yocto/build
```

**Site B** records the offer with the vulnerability the producer reported:

```
offer/build-server/bash    build-server now builds bash 5.1; in use here: 5.2.37 (not adopted). Reported: CVE-2022-3715 (high 7.8)
```

If the package data reaches the consumer a moment before the vulnerability report does, the
vulnerability arrives as a second line: `bash 5.1: vulnerability CVE-2022-3715 (high 7.8)`.

In the viewer the offered node carries a red badge and the line
`CVE-2022-3715 high 7.8`, and the card in the **Decisions** panel has a red edge and links to
the NVD entry. This is the decision point:

```bash
smg offers
# build-server builds bash 5.1; this site uses 5.2.37.
#   vulnerabilities reported for 5.1: CVE-2022-3715 (high 7.8)
#   vulnerabilities reported for 5.2.37 (in use): none reported

smg decline bash --reason "CVE-2022-3715 is unpatched in 5.1, and this bash would run our update hooks"
# Declined bash 5.1 from build-server. Still using 5.2.37.
```

The offer stays in the graph, greyed and marked *declined*, with the reason and time recorded.
`ota-agent` still depends on bash 5.2.37. The vulnerability is in the consumer's graph as
evidence about a version it does not use:

```bash
smg vulns
# CVE-2022-3715  high  7.8  bash  5.1  from peer, not adopted  offer/build-server/bash

smg query 'SELECT ?cve ?severity ?version WHERE {
  ?m a ssc:ComponentVulnerabilityMatch ; ssc:matchesComponent ?c ; ssc:matchesVulnerability ?v .
  ?c dcterms:title "bash" ; ssc:hasVersion ?version .
  ?v rdfs:label ?cve ; ssc:hasSeverity ?severity }'
```

A declined offer can still be adopted later (`smg adopt bash`); the decision is the consumer's
to change.

## Put it back

**Site A:**

```bash
sed -i '/PREFERRED_VERSION_bash/d' conf/local.conf
bitbake -c clean bash && bitbake bash
```

Site A logs `bash 5.1 -> 5.2.21` and `bash 5.2.21: CVE-2022-3715 no longer reported`, and its
drift disappears. Site B, which uses 5.2.37, now sees 5.2.21 as the offer; `smg adopt bash`
returns it to the starting state, and `smg offers` is empty again.

## Part 3: what the sites show each other

On either site:

```bash
smg identity
# TLS certificate ... subject, names it is valid for, validity, sha256 fingerprint
# Signing key ... Ed25519 public key
# PRIVATE: never leaves this machine ... tls.key, signing.key

smg peer show build-server        # the same public material, as held for the other site
```

The point to make: a site shares a certificate and a public signing key, never a private key.
For an audience that wants to see the private half exist, `smg identity --private` prints it;
replace the identity afterwards (`smg init --force --new-identity`, then re-enrol or
re-exchange).

## Part 4: one root of trust

Needs the certificate authority running ([CA.md](CA.md)) and a site that has not joined yet
(here `kali`, set up as in [THIRD-SITE.md](THIRD-SITE.md) up to step C3).

**Terminal on the authority's host:** follow its log, and keep it visible.

```bash
docker compose -f ca/docker-compose.yml logs -f --tail 20 ca
```

**Operator:** allow the site to enrol.

```bash
docker compose -f ca/docker-compose.yml exec ca smg ca token kali
```
```
TOKEN     the operator created an enrolment token for site 'kali' (one use, 24 hours)
```

**On the new site:** first with a wrong token, to show the refusal, then with the real one.

```bash
smg ca join https://ca.example.org:8455 --token wrong --fingerprint <root sha256>
# error: the authority refused: no valid enrolment token for site 'kali'

smg ca join https://ca.example.org:8455 --token <token> --fingerprint <root sha256> \
    --san kali.demo --organization "Example Org" --unit "Firmware" --country US
# This site now presents a certificate issued by the authority:
#   subject  C=US,OU=Firmware,O=Example Org,CN=kali
#   issuer   CN=SBOM Governance CA
# Peers from the authority's directory: build-server, mac
```

The authority's log tells the story as it happens:

```
CSR       from ... for site 'kali': subject CN=kali; names localhost, 127.0.0.1
REFUSED   site 'kali': no valid enrolment token for site 'kali'
CSR       from ... for site 'kali': subject C=US,OU=Firmware,O=Example Org,CN=kali; names localhost, 127.0.0.1, kali.demo
ENROLLED  site 'kali': certificate signed, serial ..., valid until ..., address https://kali.demo:8453
JOINED    site 'kali' read the directory for the first time ...; it now knows: build-server, mac
DIRECTORY site 'mac' ... received the current directory: build-server, kali, mac
```

**On Site B**, within a minute and with no file copied:

```bash
smg ca status                   # kali listed, trusted through: authority
smg federate hello kali         # mutually authenticated; both certificates chain to the root
smg peer show kali              # issued by CN=SBOM Governance CA
```

## Part 5: adapters, and a build made of two build systems

On the third site, whose build environment `telematics` is a C library and a Python agent:

```bash
smg adapter list                # built in: yocto, manifest; definitions: npm, python-requirements, dpkg, cyclonedx
smg adapter list --store        # what the shared store offers
smg adapter show python-requirements      # an adapter is a short YAML file, not code
smg adapter test python-requirements --param dir=~/sbom-governance-demo-build/telematics/telematics-agent
# python-can  4.2.2
# setuptools  80.9.0

smg status                      # one build environment, telematics/build, fed by three chained adapters
smg show telematics-agent       # depends on bash, libj1939dec, python-can, python3-can, setuptools
```

`telematics-agent`'s manifest names those five without versions. Each version comes from a
different place: `libj1939dec` from the C half's manifest, `python-can` and `setuptools` from
`requirements.txt`, `bash` and `python3-can` (the image's build of python-can, which the pin
follows) from Site A by federated query.

```bash
smg query 'SELECT ?name ?version WHERE {
  ?c dcterms:title "telematics-agent" ; ssc:dependsOn ?d .
  ?d dcterms:title ?name ; ssc:hasVersion ?version } ORDER BY ?name'
# bash         5.2.21
# libj1939dec  1.0.0
# python-can   4.2.2
# python3-can  4.2.2
# setuptools   80.9.0
```

Change the C half and watch the Python half's dependency follow:

```bash
cd ~/sbom-governance-demo-build/telematics
echo 1.1.0 > libj1939dec/VERSION && make
smg changes                     # telematics/build   libj1939dec 1.0.0 -> 1.1.0
smg drift                       # libj1939dec   built 1.1.0   installed 1.0.0
make install                    # drift gone
```

**On Site B**, `ota-agent`'s manifest names `telematics-agent` from the third site (edit the
`from:` value to the third site's name), so the daemon asks for it without being told:

```bash
smg federate sbom kali telematics-agent    # signed CycloneDX: telematics-agent, libj1939dec, python-can
smg show ota-agent              # depends on bash, openssl, telematics-agent
smg ui                          # ota-agent -> telematics-agent -> libj1939dec
```

The update agent itself can be shown on Site B at any point:

```bash
cd ~/sbom-governance-demo-build/ota-agent
make run                        # signature and digest verified, bash hooks, slot switched
make run-tampered               # REFUSED
make run-unhealthy              # ROLLED BACK
```

The third site's log (`journalctl --user -u smg -f`) names the caller and the answer given.

## Part 6: removing a site

**Operator:**

```bash
docker compose -f ca/docker-compose.yml exec ca smg ca revoke kali
```
```
REVOKED   the operator revoked site 'kali'; other sites drop it at their next directory check
```

**On Site B**, within a minute:

```bash
smg ca status                   # kali is gone from the peers
smg federate hello kali         # unknown_peer
```

Evidence already received from the revoked site stays in Site B's graph, with its origin and
issue time, and is no longer refreshed. Site B's status shows the dependency as `unknown_peer` until the site is enrolled again.

## A local change on Site B

The same daemon watches the small project:

```bash
cd ~/sbom-governance-demo-build/ota-agent
make install                 # operating environment: 1.0.0 installed on this host
echo 1.1.0 > VERSION && make
smg changes                  # ota-agent 1.0.0 -> 1.1.0
smg drift                    # built 1.1.0, installed 1.0.0
make install                 # drift gone
```

## Access control and integrity

On Site B:

```bash
smg federate get build-server /federation/v1/build-details
# denied: not authorised for scope 'build-details'
```

Site A's log (`journalctl --user -u smg -f`) shows the request, the denial and the peer it came
from. A site without a peer file on Site A cannot complete the TLS handshake at all.

A response whose signature does not verify under the key in Site A's peer file is reported as
`rejected` and never enters the graph, neither as evidence in use nor as an offer.

With a certificate authority, a certificate signed by the right root is still not enough: the
caller must be the site the directory lists under that name, with exactly that certificate.

## Notes

- With `cve-check` enabled, the first `bitbake` of the day refreshes the NVD database, which
  can take several minutes. The graph does not wait for that.
- While bitbake is running, the daemon holds back observations in which packages are missing,
  so the seconds between `clean` and the rebuild are not logged as a removal.
- Rebuilding the image (`bitbake <image>`) updates the operating environment.
- The consumer adopts the first answer it ever receives for a component; that is its starting
  point. Every later change at the producer is an offer.
