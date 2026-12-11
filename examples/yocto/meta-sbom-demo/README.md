# meta-sbom-demo

A small layer for demonstrating package version changes: two more bash versions next to the
5.2.21 that Yocto scarthgap ships.

| Recipe | Purpose |
|---|---|
| `bash_5.2.37.bb` | a newer release with no CVE in the NVD: a clean upgrade |
| `bash_5.1.bb` | the original 5.1 release, unpatched. The NVD lists CVE-2022-3715 (High, CVSS 7.8) for it, so `cve-check` reports it as Unpatched. For demonstration only; do not ship it. |

    bitbake-layers add-layer /path/to/meta-sbom-demo      # from the build directory

The layer keeps 5.2.21 selected. To switch, add one line to `conf/local.conf` and rebuild bash:

    PREFERRED_VERSION_bash = "5.2.37"      # or "5.1"

    bitbake -e bash | grep '^PV='          # confirm the version bitbake will build
    bitbake -c clean bash && bitbake bash

Remove the line (or set it to "5.2.21") and run the same commands to go back. The `clean`
makes bitbake re-install the package data when the version was built before; it keeps the
shared-state cache, so this takes seconds.

To remove the layer: `bitbake-layers remove-layer meta-sbom-demo`.
