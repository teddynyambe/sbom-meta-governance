# Installing on two sites

This guide sets up two sites that share SBOM evidence:

| | Site A: the producer | Site B: the consumer |
|---|---|---|
| Example | a Linux build server running a Yocto build | a laptop (macOS or Linux) with a small C project |
| Watches | the Yocto build and its image | the project's `sbom-manifest.yaml` |
| Federation | answers queries on port 8453 | asks Site A for the SBOM of `bash` |

Two things are optional and have their own guides: reading other build systems through
adapters ([ADAPTERS.md](ADAPTERS.md)), and replacing the hand exchange of peer files with a
certificate authority ([CA.md](CA.md)). A third site is added in [THIRD-SITE.md](THIRD-SITE.md).

Replace `build-server.example.org` with the name or address Site B uses to reach Site A.
Both sites need Python 3.9 or newer and `git`. Site B needs a C compiler and `make` for the demo
project.

## Site A: the Yocto build server

### A1. Install

```bash
git clone https://github.com/teddynyambe/sbom-meta-governance.git ~/sbom-meta-governance
cd ~/sbom-meta-governance
make install
make ui                                  # optional graph viewer
export PATH=$HOME/sbom-meta-governance/.venv/bin:$PATH    # add this line to ~/.bashrc or ~/.zshrc
smg --version
```

### A2. Configure for the build

Point `--build-dir` at the directory that holds `conf/` and `tmp*/`. Give every name or address
Site B might use to reach this machine with `--san`; the first one becomes the public URL.

```bash
smg init --site build-server \
         --adapter yocto --build-dir ~/yocto/build --name yocto \
         --san build-server.example.org
```

`--machine` and `--image` are only needed when the build directory holds more than one.
The command writes `~/.config/smg/config.yaml` and creates the site's keys under
`~/.local/share/smg/identity`.

### A3. Start the daemon

```bash
smg service install            # background service (systemd user unit)
smg status
```

The first collection of a full Yocto build takes a few seconds. `smg status` then lists two
sources, `yocto/build` and `yocto/operating`. To keep the service running after you log out, run
`sudo loginctl enable-linger $USER` once. To run in a terminal instead, use `smg daemon`.

Port 8453 must be reachable from Site B. If a firewall is in the way, see
[Connecting through an SSH tunnel](#connecting-through-an-ssh-tunnel).

### A4. Add the demo layer (optional, for the version-change demonstration)

```bash
cd ~/yocto && source oe-init-build-env build
bitbake-layers add-layer ~/sbom-meta-governance/examples/yocto/meta-sbom-demo
```

The layer adds bash 5.2.37 and bash 5.1 next to the 5.2.21 of Yocto scarthgap and keeps 5.2.21
selected, so adding it changes nothing yet.

For the vulnerability part of the demonstration the build must run Yocto's `cve-check`. Check
`conf/local.conf` for a line like this, and add it if it is missing:

```
INHERIT += "cve-check"
```

The daemon reads the reports that class writes (`tmp*/deploy/cve/<recipe>_cve.json`);
`smg vulns` lists them once the next collection has run.

## Site B: the laptop

### B1. Install

```bash
git clone https://github.com/teddynyambe/sbom-meta-governance.git ~/sbom-meta-governance
cd ~/sbom-meta-governance
make install
make ui
export PATH=$HOME/sbom-meta-governance/.venv/bin:$PATH    # add this line to ~/.zshrc
```

### B2. Get and build the demo project

```bash
git clone https://github.com/teddynyambe/sbom-governance-demo-build.git ~/sbom-governance-demo-build
cd ~/sbom-governance-demo-build/ota-agent
make && make run            # builds the agent and applies a signed sample update to a mock vehicle
```

`ota-agent` is a mock of an over-the-air update agent for a vehicle computer. Its install
hooks run in bash and it checks signatures with openssl. On a vehicle both come from the
platform image, which Site A builds, so its `sbom-manifest.yaml` declares them as
dependencies it does not build itself:

```yaml
dependencies:
  - name: bash
    from: daily-server        # must match the --site name chosen in step A2
  - name: openssl
    from: daily-server
  - name: telematics-agent    # the software the agent delivers; built at a third site
    from: kali-demo
```

Edit the `from:` values to the names of your own sites (`build-server` in this guide). The
third dependency is answered by Site C of [THIRD-SITE.md](THIRD-SITE.md); with two sites it
stays `unknown_peer`, which does no harm, or delete the entry.

### B3. Configure and start

```bash
smg init --site laptop --adapter manifest --manifest ~/sbom-governance-demo-build/ota-agent/sbom-manifest.yaml
smg service install            # launchd agent on macOS, systemd user unit on Linux
smg status
```

`--adapter manifest` suits any project that declares itself in an `sbom-manifest.yaml`. Other
build systems have their own adapters (`smg adapter list`), and several can be chained into
one build environment.

No `--san` is given, so this site only asks questions and opens no listening port.
`smg status` shows `bash` and `openssl` from `build-server` as `unknown_peer` until the next section is done.

## Make the two sites trust each other

There are two ways. This section exchanges peer files by hand, which needs nothing else and
suits two sites. With a certificate authority, each site instead runs `smg ca join` once and
the sites find each other through the authority's directory; follow [CA.md](CA.md) and skip to
[Check it](#check-it).

Each site exports a peer file holding its public certificate and public signing key, and the
other site adds it. The files contain no secrets.

```bash
# On Site A
smg peer export -o /tmp/build-server.peer.json

# On Site B
smg peer export -o /tmp/laptop.peer.json
scp build-server.example.org:/tmp/build-server.peer.json /tmp/
scp /tmp/laptop.peer.json build-server.example.org:/tmp/
smg peer add /tmp/build-server.peer.json

# On Site A: allow the laptop to request SBOMs, and nothing else
smg peer add /tmp/laptop.peer.json --scope sbom
```

Compare the `certificate sha256` line printed by `smg peer add` with the other site's own value
if the files travelled over a channel you do not trust.

To look at what was exchanged:

```bash
smg identity                  # this site's certificate, signing key and where the private keys are
smg peer show build-server    # the certificate and signing key held for the other site
```

## Check it

On Site B:

```bash
smg federate hello build-server       # mutually authenticated TLS 1.3 connection
smg federate sbom build-server bash   # signed CycloneDX SBOM, verified before it is printed
smg status                            # bash from build-server: fresh
smg show bash
smg ui                                # the local project joined to the federated SBOM
```

Within one refresh interval (30 seconds) the daemon has fetched bash's SBOM by itself, because
the project's manifest asks for it. The graph now holds `ota-agent -> bash -> ...` with bash
and its dependencies marked as received from `build-server`.

That first answer is adopted as the version this site uses. Later version changes at Site A
appear as offers (`smg offers`) and wait for `smg adopt` or `smg decline`.

To see the graph of Site A from the laptop, forward its local API and open the viewer:

```bash
ssh -L 8760:localhost:8750 build-server.example.org
# then browse to http://localhost:8760/ui/
```

Continue with [DEMO.md](DEMO.md).

## Connecting through an SSH tunnel

If port 8453 on Site A is not reachable, tunnel it and tell Site B to use the tunnel:

```bash
ssh -L 8453:localhost:8453 build-server.example.org          # keep this open
smg peer add /tmp/build-server.peer.json --url https://localhost:8453
```

Every site certificate is also valid for `localhost`, so the connection still verifies.

For a peer that came from a certificate authority's directory there is no peer file to re-add;
set the address instead: `smg peer set build-server --url https://localhost:8453`. If the
authority itself is behind the same firewall, tunnel its port too
(`ssh -L 8455:localhost:8455 ...`) and join with `https://localhost:8455`.

## Updating and removing

```bash
cd ~/sbom-meta-governance && git pull && make install && make ui
smg service install                    # restarts the daemon (needed after every update)

smg service uninstall                  # stop and remove the service
rm -rf ~/.config/smg ~/.local/share/smg   # configuration, graph, keys and peer files
```

On Site A, `bitbake-layers remove-layer meta-sbom-demo` removes the demo layer.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `The smg daemon is not running` | Start it: `smg daemon` or `smg service install`. Logs: `journalctl --user -u smg -f` (Linux), `~/.local/share/smg/daemon.log` (macOS). |
| `unknown_peer` in `smg status` | No peer file for that site name, or the manifest's `from:` does not match the peer's name. |
| `unavailable` | Site A's daemon is down, port 8453 is blocked, or Site A has not added this site's peer file (it refuses the handshake). |
| `unavailable` with `handshake operation timed out` | The port accepts connections but a firewall in between drops TLS on it (seen on campus Wi-Fi). Use the [SSH tunnel](#connecting-through-an-ssh-tunnel). |
| `untrusted: peer certificate rejected` | The host name used is not in Site A's certificate. Re-run `smg init --force --new-identity --san <name>` on Site A and exchange peer files again, or use the tunnel. |
| `denied` | Site A added this site without the scope the request needs. |
| `rejected` | The response was not signed by the key in Site A's peer file. Nothing was added to the graph. |
| `Unknown adapter '...'` | The adapter is not bundled or installed. `smg adapter list --store`, then `smg adapter install <name>`. |
| `smg ca join`: `NOT the fingerprint you gave` | The service reached is not the authority you expect, or the fingerprint was mistyped. Nothing was sent. Get the value from `smg ca root` on the authority. |
| `smg ca join`: `no valid enrolment token` | The token was used already, has expired (24 hours), or was created for a different site name than this site's `--site`. |
| A peer from the directory is `unavailable` | Its published address is not reachable from here. Set another with `smg peer set <peer> --url ...`. |
| A site is missing from `smg ca status` | It has not joined, it was revoked, or this site cannot reach the authority (it then keeps the peers it has). |
| `No pkgdata found` | `--build-dir` is not a Yocto build directory, or bitbake has not built anything there yet. |
