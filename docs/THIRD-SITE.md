# Adding a third site that both asks and answers

[INSTALL.md](INSTALL.md) sets up two sites: a producer (Site A, a Yocto build server) and a
consumer (Site B, a laptop). This guide adds **Site C**, which is both at once:

- it **consumes** bash's SBOM from Site A, like Site B does;
- it **produces**: it has its own build, listens for federated queries and answers Site B.

Site C's build environment is one product made by two build systems: a C library
(`libfastsum`) and a Python tool (`pysum`) that calls it. Three chained adapters watch it.

```
 Site A (build-server)          Site C (kali)                         Site B (mac)
 builds bash with Yocto  ──►    builds libfastsum (C) + pysum (Python) ──►  asks Site C for pysum
        bash SBOM               depends on bash from Site A                 pysum SBOM
```

Names used below: Site C is the site `kali`, reachable as `kali.demo`. Use your own.

## C1. Install and build (on Site C)

```bash
sudo apt install -y git make gcc python3-venv
git clone https://github.com/teddynyambe/sbom-meta-governance.git ~/sbom-meta-governance
git clone https://github.com/teddynyambe/sbom-governance-demo-build.git ~/sbom-governance-demo-build
cd ~/sbom-meta-governance && make install      # creates .venv and the `smg` command
cd ~/sbom-governance-demo-build/c-python
make && make run                               # C library, Python tool, and a run of both
make install                                   # the operating environment, under ~/.local
```

If the repositories are already there, `git pull` in each and run `make install` again.

## C2. Configure the site as producer and listener

```bash
P=~/sbom-governance-demo-build/c-python
smg init --site kali --san kali.demo --name fastsum \
    --adapter manifest --manifest $P/libfastsum/sbom-manifest.yaml \
    --adapter manifest --manifest $P/pysum/sbom-manifest.yaml \
    --adapter python-requirements --param dir=$P/pysum
smg service install
```

- `--san kali.demo` is what makes the site a listener: the name goes into the site's
  certificate, and the site opens the federation port (8453) for peers. Other sites must
  reach Site C under exactly this name.
- The three `--adapter` options are a chain: all three report into the one build environment
  `fastsum`.
- If this machine was initialised before, add `--force --new-identity`. A certificate cannot
  be given a new name afterwards, so the identity has to be created again.

Check:

```bash
smg status            # fastsum/build and fastsum/operating
smg show pysum        # depends on bash, libfastsum, tabulate
```

`pysum` names its three dependencies without versions. The chain fills them in: `libfastsum`
from the C library's manifest, `tabulate` from `requirements.txt`, and `bash` from Site A once
step C4 is done.

## C3. Let the sites find Site C by name

Site C's address (run on Site C): `ip -4 addr show | grep inet`.

On every site that will query Site C, add a line to `/etc/hosts` (needs sudo):

```
10.211.55.7   kali.demo
```

The name does not need to be in DNS. It must resolve on the asking machine and match a name
in Site C's certificate. If Site C's address changes, only this line changes.

## C4. Exchange peer files

Trust is pairwise: each pair of sites exchanges peer files once.

If the federation has a certificate authority ([CA.md](CA.md)), skip the exchange: get a token
from the authority's operator and run `smg ca join <authority> --token ... --san kali.demo`.
The other sites then appear as peers by themselves, and Site C appears in theirs.

**Site C and Site B** (so Site B can query Site C):

```bash
# Site C
smg peer export -o kali.peer.json            # copy this file to Site B
# Site B
smg peer add kali.peer.json
smg peer export -o mac.peer.json             # copy this file to Site C
# Site C
smg peer add mac.peer.json --scope sbom
```

**Site C and Site A** (so Site C can get bash). The same exchange, with Site A's peer file
added on Site C and `kali.peer.json` added on Site A:

```bash
# Site A
smg peer add kali.peer.json --scope sbom
# Site C
smg peer add build-server.peer.json
smg federate hello build-server
```

If `hello` times out although the server is reachable, a firewall between the sites is
dropping TLS on that port (see Troubleshooting in INSTALL.md). Site C already listens on 8453
itself, so tunnel through another local port:

```bash
ssh -f -N -L 8454:localhost:8453 build-server.example.org
smg peer add build-server.peer.json --url https://localhost:8454
```

Within the refresh interval, `smg show bash` on Site C lists bash at the version Site A builds.

## C5. Look at what is being shared

```bash
smg identity                 # this site's certificate and signing key, and where the private keys are
smg identity --pem           # the same, with the public PEM text that goes into the peer file
smg peer show mac            # what this site holds about a peer: public material only
```

For a demonstration, `smg identity --private` also prints the two private keys. A peer file
never contains them. Having shown them, replace the identity before using the site for
anything else (`smg init --force --new-identity`, then exchange peer files again).

## C6. Query Site C from Site B

```bash
smg federate hello kali                # mutual TLS works, and the answer is signed
smg federate sbom kali pysum           # print the signed CycloneDX SBOM
smg federate pull kali pysum           # add it to Site B's graph and keep it refreshed
smg show pysum
smg ui                                 # search for pysum
```

On Site C, `journalctl --user -u smg -f` shows each request, the site it came from and the
answer given.

Then change something on Site C and watch Site B:

```bash
# Site C
cd ~/sbom-governance-demo-build/c-python
echo 1.1.0 > libfastsum/VERSION && make
smg changes            # libfastsum 1.0.0 -> 1.1.0
```

Site B holds `pysum` as evidence from a peer. `pysum`'s own version did not change, so Site B
keeps the version it adopted and its copy of the SBOM is refreshed with the new library
version. Changing `pysum/VERSION` instead produces an offer on Site B, which a person there
adopts or declines.

## Limits

- Site B can ask Site C only for components Site C builds. Evidence Site C itself received
  from Site A (bash) is not passed on; Site B asks Site A for that directly.
- The steps here were exercised with two sites on one machine. The firewall workaround and
  the `/etc/hosts` step depend on your network.
