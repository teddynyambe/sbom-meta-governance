# Adding a third site that both asks and answers

[INSTALL.md](INSTALL.md) sets up two sites: a producer (Site A, a Yocto build server) and a
consumer (Site B, a laptop). This guide adds **Site C**, which is both at once:

- it **consumes** bash's SBOM from Site A, like Site B does;
- it **produces**: it has its own build, listens for federated queries and answers Site B.

Site C is a telematics supplier. Its build environment is one product made by two build
systems: a C library (`libj1939dec`) that decodes J1939 EEC1 messages, and a Python agent
(`telematics-agent`) that reads a CAN bus with python-can and calls the library. Three
chained adapters watch it. Site B's `ota-agent` is what delivers the agent to a vehicle, so
Site B depends on a component Site C builds.

```
 Site A (build-server)               Site C (kali)                              Site B (mac)
 platform supplier                   telematics supplier                        fleet integrator
 builds the OS image with Yocto ──►  builds libj1939dec (C)               ──►   builds ota-agent, which
   bash, python3-can SBOMs           + telematics-agent (Python)                delivers telematics-agent
        │                              telematics-agent SBOM                          ▲
        └───────────────── bash, openssl SBOMs ───────────────────────────────────────┘
```

Names used below: Site C is the site `kali`, reachable as `kali.demo`. Use your own.

## C1. Install and build (on Site C)

```bash
sudo apt install -y git make gcc python3-venv
git clone https://github.com/teddynyambe/sbom-meta-governance.git ~/sbom-meta-governance
git clone https://github.com/teddynyambe/sbom-governance-demo-build.git ~/sbom-governance-demo-build
cd ~/sbom-meta-governance && make install      # creates .venv and the `smg` command
cd ~/sbom-governance-demo-build/telematics
make && make run                               # C library, Python agent, and a run on a recorded bus log
make install                                   # the operating environment, under ~/.local
```

If the repositories are already there, `git pull` in each and run `make install` again.

## C2. Configure the site as producer and listener

```bash
P=~/sbom-governance-demo-build/telematics
smg init --site kali --san kali.demo --name telematics \
    --adapter manifest --manifest $P/libj1939dec/sbom-manifest.yaml \
    --adapter manifest --manifest $P/telematics-agent/sbom-manifest.yaml \
    --adapter python-requirements --param dir=$P/telematics-agent
smg service install
```

- `--san kali.demo` is what makes the site a listener: the name goes into the site's
  certificate, and the site opens the federation port (8453) for peers. Other sites must
  reach Site C under exactly this name.
- The three `--adapter` options are a chain: all three report into the one build environment
  `telematics`.
- If this machine was initialised before, add `--force --new-identity`. A certificate cannot
  be given a new name afterwards, so the identity has to be created again.

Check:

```bash
smg status            # telematics/build and telematics/operating
smg show telematics-agent        # depends on bash, libj1939dec, python-can, python3-can, setuptools
```

`telematics-agent` names its dependencies without versions. The chain fills them in:
`libj1939dec` from the C library's manifest, `python-can` and `setuptools` from `requirements.txt`, and `bash`
and `python3-can` (the platform image's build of python-can) from Site A once step C4 is done.

To read frames off a bus and not from the recorded log, see `make vcan` and `make live` in
the demo project's README (Linux, needs `can-utils`).

## C3. Let the sites find Site C by name

Site C's address (run on Site C): `ip -4 addr show | grep inet`.

On every site that will query Site C, add a line to `/etc/hosts` (needs sudo):

```
10.211.55.7   kali.demo
```

The name does not need to be in DNS. It must resolve on the asking machine and match a name
in Site C's certificate. If Site C's address changes, only this line changes.

## C4. Make the sites trust each other

Use the certificate authority if the federation has one; otherwise exchange peer files.

### With a certificate authority (recommended)

The authority's operator creates a one-time token for this site's name and gives it to you
with the root fingerprint ([CA.md](CA.md)):

```bash
# on the authority's host
docker compose -f ca/docker-compose.yml exec ca smg ca token kali
```

On Site C:

```bash
smg ca join https://ca.example.org:8455 --token <token> --fingerprint <root sha256> \
    --san kali.demo --organization "Example Org" --unit "Firmware" --country US
smg ca status                      # the other sites are listed as peers, "trusted through: authority"
smg federate hello build-server
```

Within a minute Site C appears in the other sites' peer lists too. Nothing is copied by hand.
To watch it happen, follow the authority's log while you join (see C7).

If a firewall drops TLS to the authority's host (see Troubleshooting in INSTALL.md), tunnel
both ports. Site C listens on 8453 itself, so the producer's port needs another local number:

```bash
ssh -f -N -L 8455:localhost:8455 -L 8454:localhost:8453 build-server.example.org
smg ca join https://localhost:8455 --token <token> --fingerprint <root sha256> --san kali.demo
smg peer set build-server --url https://localhost:8454
```

### Without one: exchange peer files

Trust is pairwise: each pair of sites exchanges peer files once.

```bash
# Site C and Site B (so Site B can query Site C)
smg peer export -o kali.peer.json            # on Site C; copy the file to Site B
smg peer add kali.peer.json                  # on Site B
smg peer export -o mac.peer.json             # on Site B; copy the file to Site C
smg peer add mac.peer.json --scope sbom      # on Site C

# Site C and Site A (so Site C can get bash): the same, both ways
smg peer add kali.peer.json --scope sbom     # on Site A
smg peer add build-server.peer.json          # on Site C   (--url https://localhost:8454 through a tunnel)
smg federate hello build-server
```

Either way, within the refresh interval `smg show bash` on Site C lists bash at the version
Site A builds. The SBOM for `python3-can` arrives with whatever vulnerabilities Site A's
`cve-check` reported for the packages under it; `smg vulns` lists them.

## C5. Look at what is being shared

```bash
smg identity                 # this site's certificate and signing key, and where the private keys are
smg identity --pem           # the same, with the public PEM text (what a peer file or the directory carries)
smg peer show mac            # what this site holds about a peer: public material only
smg ca status                # the authority joined, who issued this site's certificate, every peer
```

For a demonstration, `smg identity --private` also prints the two private keys. A peer file
never contains them. Having shown them, replace the identity before using the site for
anything else (`smg init --force --new-identity`, then exchange peer files again).

## C6. Query Site C from Site B

```bash
smg federate hello kali                # mutual TLS works, and the answer is signed
smg federate sbom kali telematics-agent    # print the signed CycloneDX SBOM
smg show telematics-agent              # from peer, in use: ota-agent's manifest asks for it
smg ui                                 # ota-agent -> telematics-agent -> libj1939dec, python-can
```

Site B's `ota-agent/sbom-manifest.yaml` names the site after `from:` for `telematics-agent`.
It must be the name Site C enrolled under; edit it if yours differs. For a component no
manifest asks for, `smg federate pull kali <component>` adds it to Site B's graph.

On Site C, `journalctl --user -u smg -f` shows each request, the site it came from and the
answer given.

Then change something on Site C and watch Site B:

```bash
# Site C
cd ~/sbom-governance-demo-build/telematics
echo 1.1.0 > libj1939dec/VERSION && make
smg changes            # libj1939dec 1.0.0 -> 1.1.0
```

Site B holds `telematics-agent` as evidence from a peer. The agent's own version did not
change, so Site B keeps the version it adopted and its copy of the SBOM is refreshed with the
new library version. Changing `telematics-agent/VERSION` instead produces an offer on Site B,
which a person there adopts or declines.

## C7. Watch the authority, and remove the site again

On the authority's host:

```bash
docker compose -f ca/docker-compose.yml logs -f --tail 20 ca
# TOKEN     the operator created an enrolment token for site 'kali' (one use, 24 hours)
# CONNECTION from ... asked for the root certificate (first step of joining)
# CSR       from ... for site 'kali': subject OU=Firmware,O=Example Org,C=US,CN=kali; names localhost, 127.0.0.1, kali.demo
# ENROLLED  site 'kali': certificate signed, serial ..., valid until ..., address https://kali.demo:8453
# JOINED    site 'kali' read the directory for the first time ...; it now knows: build-server, mac
# DIRECTORY site 'mac' ... received the current directory: build-server, kali, mac

docker compose -f ca/docker-compose.yml exec ca smg ca revoke kali      # un-enrol
# REVOKED   the operator revoked site 'kali'; other sites drop it at their next directory check
```

After the revocation, `smg federate hello kali` on Site B fails within a minute: the site is
no longer among its peers.

## Limits

- Site B can ask Site C only for components Site C builds. Evidence Site C itself received
  from Site A (bash) is not passed on; Site B asks Site A for that directly.
- The three-adapter chain, a listening third site and enrolment with the authority were each
  exercised with sites simulated on one machine, and the authority with two real sites. The
  firewall workaround and the `/etc/hosts` step depend on your network.
