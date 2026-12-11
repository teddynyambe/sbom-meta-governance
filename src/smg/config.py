"""Site configuration: one YAML file per site."""
from __future__ import annotations

import os
import socket
from pathlib import Path

import yaml

DEFAULT_PATH = Path(os.environ.get("SMG_CONFIG", "~/.config/smg/config.yaml")).expanduser()

DEFAULTS = {
    "site": socket.gethostname().split(".")[0],
    "state_dir": "~/.local/share/smg",
    "interval": 5,                       # seconds between checks of each environment
    "api": {"host": "127.0.0.1", "port": 8750},
    "collectors": [],
    "adapters": {"store": "https://raw.githubusercontent.com/teddynyambe/sbom-meta-governance/main/src/smg/adapters"},
    "federation": {
        "enabled": True,
        "listen": {"host": "0.0.0.0", "port": 8453},
        "public_url": "",                # how peers reach this site, e.g. https://host:8453
        "refresh": 30,                   # seconds between re-queries of subscribed evidence
        "timeout": 10,                   # seconds before a peer is reported unavailable
        "max_age": 86400,                # seconds after issue time when evidence is stale
    },
}


def _merge(base: dict, override: dict) -> dict:
    out = dict(base)
    for key, value in (override or {}).items():
        out[key] = _merge(out[key], value) if isinstance(value, dict) and isinstance(out.get(key), dict) else value
    return out


def load(path: str | os.PathLike | None = None) -> dict:
    path = Path(path).expanduser() if path else DEFAULT_PATH
    if not path.exists():
        raise SystemExit(f"No configuration at {path}. Create one with: smg init")
    cfg = _merge(DEFAULTS, yaml.safe_load(path.read_text()) or {})
    cfg["path"] = str(path)
    cfg["state_dir"] = str(Path(cfg["state_dir"]).expanduser())
    return cfg


def save(cfg: dict, path: str | os.PathLike | None = None) -> Path:
    path = Path(path).expanduser() if path else DEFAULT_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    body = {k: v for k, v in cfg.items() if k != "path"}
    path.write_text(yaml.safe_dump(body, sort_keys=False))
    return path


def state_dir(cfg: dict) -> Path:
    path = Path(cfg["state_dir"])
    path.mkdir(parents=True, exist_ok=True)
    return path


def api_url(cfg: dict) -> str:
    return f"http://{cfg['api']['host']}:{cfg['api']['port']}"
