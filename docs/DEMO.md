# Demonstration: a version change travels through both graphs

Prerequisite: both sites installed as described in [INSTALL.md](INSTALL.md), including the demo
layer on Site A (step A4).

The demonstration changes the version of bash in the Yocto build and shows three things:

1. Site A's graph records the change as soon as bitbake has packaged the new version.
2. Site A reports drift: bash is built at the new version while the deployed image still
   carries the old one.
3. Site B's graph, which depends on bash through its own project, receives the new version by
   federated query without anyone asking.

## Set up the windows

**Terminal 1, Site A:** follow the change log.

```bash
smg changes -f
```

**Terminal 2, Site B:** follow the change log.

```bash
smg changes -f
```

**Browser, Site B:** `smg ui` for the local graph. For Site A's graph, run
`ssh -L 8760:localhost:8750 build-server.example.org` and open `http://localhost:8760/ui/`,
then search for `bash`.

Starting state, on either site:

```bash
smg show bash          # 5.2.21 everywhere
smg drift              # none
```

## Change the version and build

**Terminal 3, Site A:**

First change the version in the build configuration. Without this step bitbake rebuilds
5.2.21 and nothing changes in either graph.

```bash
cd ~/yocto && source oe-init-build-env build
echo 'PREFERRED_VERSION_bash = "5.2.37"' >> conf/local.conf    # or add the line in an editor
bitbake -e bash | grep '^PV='                                  # PV="5.2.37"
```

Then build:

```bash
bitbake -c clean bash && bitbake bash
```

The `clean` matters when switching between two versions that have both been built before:
bitbake keeps completion stamps for each version and would otherwise skip re-installing the
package data of the one being switched to. With a version that has never been built, plain
`bitbake bash` is enough. `clean` keeps the shared-state cache, so the rebuild takes seconds.

## What to observe

**Terminal 1 (Site A)**, when bitbake reaches the packaging tasks:

```
uthp/build     bash 5.2.21 -> 5.2.37
uthp/build     bash-loadable 5.2.21 -> 5.2.37
...
```

**Site A**, afterwards:

```bash
smg drift
# component  build environment  operating environment
# bash       5.2.37             5.2.21

smg show bash
# build      5.2.37   uthp/build       base-files, libc6, libtinfo5, update-alternatives-opkg
# operating  5.2.21   uthp/operating   -
```

In Site A's viewer, bash appears twice: 5.2.37 attached to the build environment, and 5.2.21
attached to the image, both ringed as drift. Packages that require bash now point at 5.2.37.

**Terminal 2 (Site B)**, within the refresh interval (30 seconds):

```
peer/build-server/bash     bash 5.2.21 -> 5.2.37
```

In Site B's viewer the `uthp-hello -> bash` edge now ends at bash 5.2.37, and the node flashes
when the change arrives.

```bash
smg query 'SELECT ?version WHERE {
  ?c dcterms:title "uthp-hello" ; ssc:dependsOn ?b .
  ?b dcterms:title "bash" ; ssc:hasVersion ?version }'
# 5.2.37
```

Notes:

- If the build has `cve-check` enabled, `bitbake bash` may keep running for some minutes after
  the change has appeared, while it refreshes its vulnerability database (at most once a day).
  The graph does not wait for that.
- While bitbake is running, the daemon holds back observations in which packages are missing,
  so the few seconds between `clean` and the rebuild are not logged as a removal.
- Rebuilding the image (`bitbake <image>`) updates the operating environment, and the drift
  disappears.

## A local change on Site B

The same mechanism works for the small project:

```bash
cd ~/sbom-governance-demo-build
make install                 # operating environment: 1.0.0 installed on this host
echo 1.1.0 > VERSION && make
smg changes                  # uthp-hello 1.0.0 -> 1.1.0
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
`rejected` and never enters the graph; the previous accepted answer stays.

## Put it back

**Site A:**

```bash
sed -i '/PREFERRED_VERSION_bash/d' conf/local.conf
bitbake -c clean bash && bitbake bash
```

Both change logs show `bash 5.2.37 -> 5.2.21`, and the drift is gone. Both versions are now in
bitbake's shared-state cache, so switching again takes well under a minute.
