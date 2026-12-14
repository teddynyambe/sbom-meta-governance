# Certificate authority: one root of trust

By default two sites trust each other by exchanging peer files by hand, and every site's
certificate is self-signed. The certificate authority (CA) service replaces both:

- **One root of trust.** The authority holds a root key. Every site's certificate is signed by it.
- **Certificates from CSRs.** A site generates its own key, sends a certificate signing request
  (CSR) and gets a certificate back. The private key never leaves the site.
- **No copying of peer files.** The authority publishes a directory of enrolled sites. Each
  site's daemon copies it into its peer list on a timer.

```
                     ┌──────────────── authority (Docker container) ───────────────┐
                     │ root key + certificate    tokens    directory of sites      │
                     └──────▲──────────────────────────▲───────────────┬───────────┘
          1. CSR + one-time │           3. directory   │               │ 3.
             token          │ 2. certificate           │               ▼
                      ┌─────┴─────┐  4. federated queries, both   ┌───────────┐
                      │  site A   │◄─────────────────────────────►│  site B   │
                      └───────────┘   certificates chain to root   └───────────┘
```

The authority is not involved in step 4. If it is down, sites keep the peers they have.

## Run the authority

On the machine that hosts it (Docker required), from a checkout of this repository:

```bash
SMG_CA_SANS="ca.example.org" docker compose -f ca/docker-compose.yml up -d --build
docker compose -f ca/docker-compose.yml logs ca      # prints the root fingerprint
```

- `SMG_CA_SANS`: the host names or addresses sites will use to reach the service. They go
  into the service's own certificate. `localhost` is always included.
- `SMG_CA_PORT`: the port on the host (default 8455).
- `SMG_CA_NAME`: the authority's name in the root certificate.

The first start creates the root. Its key is in the volume `smg-ca-data`; whoever has that
volume can issue certificates, so restrict access to the host and back the volume up.

Without Docker the same service runs as `smg ca init --san ca.example.org` then `smg ca serve`.

## Watch the authority

```bash
docker compose -f ca/docker-compose.yml logs -f --no-log-prefix --tail 20 ca
```

Every line is `# HH:MM KEYWORD what happened`, short enough for a narrow terminal:

```
# 14:05 TOKEN created for kali (one use, 24 h)
# 14:06 CONNECTED 192.0.2.7 TLSv1.3, wants root cert
# 14:06 CSR kali asks for: localhost, 127.0.0.1, kali.demo
# 14:06 ISSUED kali cert 5f0c2a91 to 2027-12-14
# 14:06 JOINED kali now sees: build-server, mac
```

The keyword is coloured (green: issued, joined; red: refused, rejected, revoked; yellow: token,
CSR; cyan: connections and the directory). `SMG_LOG_COLOR=0` turns the colours off. Times are
UTC unless `SMG_CA_TZ` names a time zone when the service is created, for example
`SMG_CA_TZ=America/Denver`.

| Line starts with | Meaning |
|---|---|
| `CREATED`, `STARTED`, `ROOT` | the service created its root (first start only) and started; the root fingerprint sites check when they join |
| `TOKEN` | the operator created an enrolment token for a site |
| `CONNECTED` | a client asked for the root certificate, the first step of joining |
| `CSR` | a signing request arrived: the site name and the names it asks for |
| `ISSUED` | the request was accepted and a certificate signed: the start of its serial number and its last day |
| `REFUSED` | the request was turned down, with the reason (wrong or used token, wrong name, ...) |
| `JOINED` | an enrolled site read the directory for the first time, and which sites it now knows |
| `DIRECTORY` | a site received a directory that changed since it last looked |
| `REVOKED` | the operator revoked a site |
| `REJECTED` | a connection failed the TLS handshake |

Sites check the directory every minute; those routine checks are logged only when the
directory has changed, so the log stays readable. Enrolled sites present their certificate to
the authority, which is how the log names them.

## Enrol a site

**Operator of the authority:** create a one-time token for the site and pass it, with the
root fingerprint, to the site's administrator by a channel you trust.

```bash
docker compose -f ca/docker-compose.yml exec ca smg ca token kali
# Enrolment token for site 'kali' (works once, for 24 hours): Xy...
# Root fingerprint: 3f9a...
```

**On the site** (already set up with `smg init`):

```bash
smg ca join https://ca.example.org:8455 --token Xy... --fingerprint 3f9a... \
    --san kali.demo \
    --organization "Example Org" --unit "Firmware" --country US --state Colorado \
    --locality "Fort Collins" --email admin@example.org
```

What happens:

1. The site fetches the root certificate and compares its fingerprint with the one you gave.
   Without `--fingerprint` it shows the fingerprint and asks. On a mismatch nothing is sent.
2. It builds a CSR for its TLS key. The common name is the site's name; the other subject
   fields are the ones you supplied; `--san` lists the names peers use to reach the site.
3. The authority checks the token, checks that the CSR is signed by its own key and names the
   site the token was made for, signs a certificate valid for one year and lists the site.
4. The site installs the certificate and the root, and copies the directory into its peers.

The running daemon notices the new certificate; no restart is needed (a daemon started before
upgrading to v0.4.0 must be restarted once). Check with:

```bash
smg ca status          # authority, this site's certificate, peers and how each is trusted
smg identity           # subject, issuer and names of this site's certificate
```

Repeat for every site. Sites then appear in each other's peer list within a minute
(`federation.ca.sync` seconds, default 60), and `smg federate hello <site>` works with no
peer file exchanged.

## What a site may ask, and how it reaches a peer

A peer from the directory may request SBOMs (`sbom`). Both settings are local decisions and
survive directory updates:

```bash
smg peer set kali --scope sbom --scope build-details     # allow more
smg peer set build-server --url https://localhost:8453   # reach it another way, e.g. an SSH tunnel
smg peer set build-server --url ""                       # back to the published address
```

## Remove a site

```bash
docker compose -f ca/docker-compose.yml exec ca smg ca revoke kali
docker compose -f ca/docker-compose.yml exec ca smg ca sites
```

`revoke` also cancels a token the site has not used yet, so it un-enrols a site at either
stage. Each site drops the revoked site at its next directory check.

The revoked site's own certificate file does not change: its dates are fixed when it is
signed, so they still read as in date. Whether the federation accepts a certificate is
recorded in the directory, and `smg ca status` asks it:

```
This site   CN=kali
  issued by CN=SBOM Governance CA, dates 2026-12-11 to 2027-12-11
  standing  REVOKED: revoked by the authority on 2026-12-11T21:14:19Z; other sites refuse this site's requests and answers
```

The other values of `standing` are `VALID`, `SUPERSEDED` (a newer certificate was issued for
the name), `NOT LISTED`, `EXPIRED` and `UNKNOWN` (the authority could not be reached). From then on the revoked site's
requests are refused and its answers are not accepted.

## How trust is checked

- **To the authority:** every call after the first is verified against the root. The first
  call fetches the root, and its fingerprint is what a person confirms.
- **Between sites:** the TLS handshake requires a certificate that chains to the root, in both
  directions. On top of that, a site is served or believed only if the certificate presented
  is exactly the one the directory lists for it. A certificate from the right root is not
  enough if the site is not in the directory.
- **Evidence:** each SBOM is still signed with the site's separate Ed25519 key. The site sends
  the public half when it enrols, and the directory publishes it.
- **Mixed federations:** peers added by hand with self-signed certificates keep working beside
  peers from the directory.

## Configuration written by `smg ca join`

```yaml
federation:
  ca:
    url: https://ca.example.org:8455
    sync: 60          # seconds between directory checks (optional)
    scopes: [sbom]    # what directory peers may request by default (optional)
```

## Limits

- **Revocation is by directory, not CRL or OCSP.** It takes effect when each site next reads
  the directory. A site that cannot reach the authority keeps its current peers.
- **Certificates last one year and are not renewed automatically.** Renew with a new token
  and `smg ca join` again.
- **One root, no intermediates.** The root key is online, inside the container. That suits a
  demonstration and a small federation; a production authority would keep the root offline.
- **A token names the site, not the host.** The authority signs whatever alternative names the
  CSR asks for. This does not let one site pose as another, because peers also match the exact
  certificate the directory lists for a site name.
- **The directory is readable by anyone who can reach the port.** It holds public material
  only (names, addresses, certificates, public signing keys).
