# Adapters

An **adapter** tells the daemon how to read one kind of build system. Most adapters are not
code. They are a short YAML file, an *adapter definition*, that says where the build system
keeps its facts and how to find each component's name, version and dependencies in them.

Three things follow from that:

1. **Supporting a new build system means writing a file**, not changing the daemon.
2. **Adapters chain.** A build environment made of several build systems lists one adapter for
   each, and the daemon presents them as one environment.
3. **Adapters are shared through a store**: a git repository of definition files that any site
   can install from and any developer can contribute to.

## What is available

```bash
smg adapter list            # usable on this site
smg adapter list --store    # in the store
smg adapter show npm        # print a definition
```

| Adapter | Kind | Reads |
|---|---|---|
| `yocto` | built in (code) | Yocto package data, image contents, cve-check reports |
| `manifest` | built in (code) | a project's `sbom-manifest.yaml`; the only adapter that can name dependencies held by another site (`from:`) |
| `npm` | definition | `package-lock.json` |
| `python-requirements` | definition | pinned lines in `requirements.txt` |
| `dpkg` | definition | packages installed on a Debian, Ubuntu or Kali host (runs `dpkg-query`) |
| `cyclonedx` | definition | any CycloneDX JSON SBOM a build tool writes |

`yocto` and `manifest` stay code because they do more than read records: Yocto needs name
resolution between recipes and packages and matching of CVE reports; the manifest adapter asks
other sites for evidence.

## Using an adapter

In `~/.config/smg/config.yaml`:

```yaml
collectors:
  - adapter: npm
    name: webshop              # the build environment's name; sources become webshop/build
    dir: ~/src/webshop         # a parameter the npm adapter declares
```

or at set-up time:

```bash
smg init --site laptop --adapter npm --param dir=~/src/webshop --name webshop
```

Try an adapter before configuring it. This reads once, prints what it finds and changes nothing:

```bash
smg adapter test npm --param dir=~/src/webshop
```

## Chaining adapters

A product is rarely one build system. Suppose `make` assembles an appliance from a Node.js
front end and a Python service, installed on a Debian host. No single adapter sees all of it:

```yaml
collectors:
  - name: appliance
    chain:
      - adapter: manifest                      # the product itself, and what it is made of
        manifest: ~/src/appliance/sbom-manifest.yaml
      - adapter: npm                           # the Node.js parts, with versions
        dir: ~/src/appliance/frontend
      - adapter: python-requirements           # the Python parts, with versions
        dir: ~/src/appliance/service
      - adapter: dpkg                          # what is installed on this host
```

```bash
smg init --site laptop --name appliance \
    --adapter manifest --manifest ~/src/appliance/sbom-manifest.yaml \
    --adapter npm --adapter python-requirements --param dir=~/src/appliance
```

What the chain does:

- **One environment.** Every adapter's components land in the same two sources,
  `appliance/build` and `appliance/operating`, so drift, the change log and the viewer treat
  the product as one thing.
- **Links across adapters.** A dependency that one adapter knows only by name is joined to the
  version another adapter found. The manifest can say

  ```yaml
  component: {name: appliance, version_file: VERSION}
  dependencies:
    - name: frontend          # version comes from the npm adapter
    - name: requests          # version comes from the python-requirements adapter
    - name: bash
      from: build-server      # version comes from another site, by federated query
  ```

  and the graph then holds `appliance → frontend 2.0.0 → express 4.19.2 → ...` and
  `appliance → requests 2.32.3`, without versions being repeated in the manifest.
- **Order matters once.** If two adapters report the same component name with different
  versions, both versions are in the graph, and the adapter listed first is the one the change
  log and drift report use.

## The adapter store

The store is a directory of definition files in a git repository, with an `index.yaml` beside
them. The default store is this repository's `src/smg/adapters/`. A site installs from it:

```bash
smg adapter list --store
smg adapter install dpkg --allow-commands                  # by name, from the store
smg adapter install ./my-adapter.yaml         # or from a file
smg adapter remove dpkg
```

Installed definitions go to `~/.config/smg/adapters/` and take precedence over bundled ones of
the same name. An organisation can run its own store (any URL or directory that holds the
files) and point its sites at it:

```yaml
adapters:
  store: https://git.example.org/raw/build-adapters/main
```

**Adapters that run programs.** A definition may read a command's output instead of a file
(`dpkg` runs `dpkg-query`). Such a definition executes on every machine that uses it, so
`smg adapter install` lists the programs and refuses unless you pass `--allow-commands`.
Commands are a program and its arguments; there is no shell, so parameters cannot inject
further commands. Read a definition before allowing it (`smg adapter show`, or open the file).

**Contributing an adapter.** Add `<name>.yaml` to the store directory, run
`python -m smg.adapters` to regenerate `index.yaml`, run the tests and open a pull request.
The tests check that every definition in the store is valid and that the index matches.

## Writing a definition

```yaml
adapter: npm                         # lower-case name, unique in the store
description: Node.js project - the packages locked in package-lock.json
parameters:                          # what a site must or may configure
  dir:
    description: project directory
    required: true                   # or  default: <value>
environments:
  build:                             # and/or  operating:
    read:                            # one or more things to read
      - file: "{dir}/package-lock.json"   # parameters in braces; wildcards (*, **) allowed
        format: json
        each: packages
        name: [name, "@key"]
        name_match: '(?:.*node_modules/)?(.+)'
        version: version
        depends: [dependencies, optionalDependencies]
```

`build` is what the workspace produces; `operating` is what is deployed or installed.

**Where to read**

| Key | Meaning |
|---|---|
| `file` | a path; `{parameter}` is replaced, `~` and wildcards are expanded; every match is read |
| `command` | a list: program and arguments. Its standard output is read. Absent program or a non-zero exit means "this environment is not here" |
| `every` | for a command, seconds between runs when checking for change (default 60) |

**How to read: `format: json` or `format: yaml`**

| Key | Meaning |
|---|---|
| `each` | dotted path to a list or mapping; each element is one component. Without `each` the whole document is one component |
| `name`, `version` | dotted path inside the element, or `@key` (the element's key in a mapping), or `@value` (the element itself). A list means "the first that is not empty" |
| `depends` | dotted path to the dependencies: a mapping (its keys are used), a list of names, or a string. May be a list of paths |

**How to read: `format: lines`**

| Key | Meaning |
|---|---|
| `match` | a regular expression applied to each line, with named groups `(?P<name>...)`, and optionally `(?P<version>...)` and `(?P<depends>...)`. Lines that do not match are skipped |

**Cleaning up, any format**

| Key | Meaning |
|---|---|
| `name_match`, `version_match` | a regular expression; the first group (or the whole match) is kept, and a component whose name does not match is dropped |
| `depends_split` | how to split a dependency string (default: commas and white space) |
| `depends_match` | applied to each dependency after splitting, e.g. to drop a version constraint |

A component with no version is recorded with version `unknown`.

**Check your work**

```bash
smg adapter test ./my-adapter.yaml --param dir=~/src/project
```

The command reports every problem in the definition, or prints the components it found.

## Limits

- A definition yields components, versions and dependencies. It cannot report vulnerabilities
  or ask other sites for evidence; those need the built-in adapters or a code module under
  `src/smg/collectors/`.
- Formats are JSON, YAML and line-oriented text. A build system that only writes XML or TOML
  needs a tool that converts it (many can write CycloneDX JSON, which `cyclonedx` reads).
- The `cyclonedx` adapter reads components, not the dependency section.
- The store has no signatures. `index.yaml` carries a SHA-256 of each definition, which
  detects a damaged download, not a malicious store. Install only from a store you trust.
- Chains have been exercised with the manifest, npm and python-requirements adapters together;
  combinations that include `yocto` are supported by the same code but have not been run.
