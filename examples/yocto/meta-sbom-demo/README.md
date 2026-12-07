# meta-sbom-demo

A one-recipe layer for demonstrating a package version change: bash 5.2.37 next to the
5.2.21 that Yocto scarthgap ships.

    bitbake-layers add-layer /path/to/meta-sbom-demo      # from the build directory

The layer keeps 5.2.21 selected. To switch, add one line to `conf/local.conf` and rebuild bash:

    PREFERRED_VERSION_bash = "5.2.37"

    bitbake -c clean bash && bitbake bash

Remove the line (or set it to "5.2.21") and run the same two commands to go back. The `clean`
makes bitbake re-install the package data when both versions have been built before; it keeps
the shared-state cache, so this takes seconds.
To remove the layer: `bitbake-layers remove-layer meta-sbom-demo`.
