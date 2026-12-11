"""python -m smg.adapters: regenerate index.yaml from the definitions in this directory."""
import yaml

from . import bundled_dir, make_index

directory = bundled_dir()
(directory / "index.yaml").write_text(
    "# Generated: python -m smg.adapters. Lists what `smg adapter list --store` shows.\n"
    + yaml.safe_dump(make_index(directory), sort_keys=True, width=200))
print(f"wrote {directory / 'index.yaml'}")
