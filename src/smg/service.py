"""Run the daemon as a background service: systemd (user unit) on Linux, launchd on macOS."""
from __future__ import annotations

import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path

LABEL = "edu.colostate.systemscyber.smg"


def _smg() -> str:
    beside = Path(sys.executable).parent / "smg"
    return str(beside if beside.exists() else shutil.which("smg") or "smg")


def _run(*cmd) -> bool:
    try:
        return subprocess.run(cmd, capture_output=True, text=True).returncode == 0
    except OSError:
        return False


def install(config_path: str, state_dir: str) -> str:
    log = Path(state_dir) / "daemon.log"
    if platform.system() == "Darwin":
        plist = Path("~/Library/LaunchAgents").expanduser() / f"{LABEL}.plist"
        plist.parent.mkdir(parents=True, exist_ok=True)
        plist.write_text(f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>{LABEL}</string>
  <key>ProgramArguments</key><array>
    <string>{_smg()}</string><string>--config</string><string>{config_path}</string><string>daemon</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>{log}</string>
  <key>StandardErrorPath</key><string>{log}</string>
</dict></plist>
""")
        _run("launchctl", "unload", str(plist))
        ok = _run("launchctl", "load", "-w", str(plist))
        return (f"{'Started' if ok else 'Wrote'} launchd agent {plist}\nLog: {log}"
                + ("" if ok else f"\nStart it with: launchctl load -w {plist}"))

    unit = Path("~/.config/systemd/user/smg.service").expanduser()
    unit.parent.mkdir(parents=True, exist_ok=True)
    unit.write_text(f"""[Unit]
Description=SBOM metadata governance daemon
After=network-online.target

[Service]
ExecStart={_smg()} --config {config_path} daemon
Restart=on-failure
RestartSec=5
Environment=PYTHONUNBUFFERED=1

[Install]
WantedBy=default.target
""")
    ok = _run("systemctl", "--user", "daemon-reload") and _run("systemctl", "--user", "enable", "--now", "smg.service")
    _run("systemctl", "--user", "restart", "smg.service")
    lines = [f"{'Started' if ok else 'Wrote'} systemd user unit {unit}",
             "Log: journalctl --user -u smg -f"]
    if not ok:
        lines.append("Start it with: systemctl --user daemon-reload && systemctl --user enable --now smg")
    lines.append(f"To keep it running after you log out: sudo loginctl enable-linger {os.environ.get('USER', '$USER')}")
    return "\n".join(lines)


def uninstall() -> str:
    if platform.system() == "Darwin":
        plist = Path("~/Library/LaunchAgents").expanduser() / f"{LABEL}.plist"
        _run("launchctl", "unload", str(plist))
        plist.unlink(missing_ok=True)
        return f"Removed {plist}"
    _run("systemctl", "--user", "disable", "--now", "smg.service")
    unit = Path("~/.config/systemd/user/smg.service").expanduser()
    unit.unlink(missing_ok=True)
    _run("systemctl", "--user", "daemon-reload")
    return f"Removed {unit}"
