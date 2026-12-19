"""Demo director: types the demonstration's commands into tmux panes, one pane per site.

    demo/director layout                 create the tmux session with one named pane per site
    demo/director check                  can every pane be reached, and is it at a prompt?
    demo/director fit                    make the session fill the window that watches it (prepare,
                                         run and connect do this themselves)
    demo/director list                   the stage files
    demo/director status                 which stages have passed, and the next command
    demo/director run 01                 run a stage step by step (Enter runs the next step)
    demo/director run 01 --auto          run a stage without stopping, for recording
                                         (space bar pauses and continues, q stops)
    demo/director clear                  clear every pane's screen
    demo/director connect                after a break: reopen the SSH tunnels, reconnect panes whose
                                         connection was lost, and report on the services
    demo/director reset all              remove the installation from every site, to start again
    demo/director reset 02               undo one stage (its `undo:` steps); it must be the latest
                                         stage run, so 01 cannot be reset while 02 is in place
    demo/director run 01 --from 4        start at step 4

The short demonstration (about five minutes; the phases are in demo/stages/short/):
    demo/director prepare                off camera: wipe every site and put back what is not shown
                                         (commands are typed at once; --type-delay 0.02 for the effect)
    demo/director run short              every phase in turn, step by step (--auto: without stopping)
    demo/director run s2                 one phase by itself
    demo/director vars                   values captured so far (tokens, fingerprints)
    demo/director diagram                a sequence diagram in the browser that follows the short run
    demo/director diagram --tui          the same diagram in the terminal

Pacing, for `run` (manual or --auto) and `reset`:
    --type-delay 0.005                   seconds between typed characters (default 0.02; 0 = at once)
    --hold 4                             seconds a result stays on screen in an automatic run (default 2)
Either can be set once for every run in demo/hosts.yaml:  type_delay: 0.005   hold: 3
    demo/director close                  end the tmux session

Watch (and record) the panes in another terminal window:  tmux attach -r -t smg-demo
(-r is read-only: a key pressed in that window cannot land in a pane.)

Every pane is a real shell that stays open: the Mac's is local, the others are ssh sessions.
The director types a command, waits for the shell's prompt to come back, and checks the
output against the text the step expects. A step that fails stops the run.

Keys while a stage runs (in the director's window):
    manual     Enter = run the step, s = skip it, c = clear the panes, h = show each pane's
               host name (types `hostname` in it), k = check connections
               (the same as `connect`), r = reset every site and start again, q = quit
    --auto     space bar = pause and continue, c = clear the panes, h = show host names, k = check connections,
               r = reset and start again, q = stop; a key takes effect when the current step ends

A stage is a YAML file in demo/stages/. Nothing but commands is typed into the panes; what a
step is for is its `desc`, shown in green in the director's window as "#### 3/16 ...".

    title: "Stage 1: installation"
    confirm: "text"                # optional: ask before running (for destructive stages)
    steps:
      - desc: "Clone the repository"        # shown in the director's window
        pane: Mac
        run: git clone {{repo}}/sbom-meta-governance.git
        expect: "Cloning into"              # regular expression the output must contain
        timeout: 120                        # seconds to wait for the prompt (default 60)
        hold: 3                             # seconds to leave the result on screen (--auto)
        capture: {token: "token: (\\S+)"}   # keep part of the output as {{token}}
        fail_ok: true                       # the command is expected to exit non-zero (maybe: either)
        clear_first: true                   # clear the pane before typing, so the command stays visible
        background: true                    # do not wait for a prompt (a log that keeps running)
        retry: {every: 10, times: 12}       # run again until `expect` matches
      - desc: "The same command typed in several panes at the same time"
        panes: [Mac, Daily-Server, Kali-Demo]
        run: git --version
      - desc: "A different command in each pane, typed at the same time"
        together:
          - {pane: Mac, run: "make install", expect: "Installed"}
          - {pane: Kali-Demo, run: "make install", expect: "Installed"}
      - desc: "Press keys instead of typing a command"
        pane: CA-Log
        keys: C-c
      - pause: "Click Adopt in the browser" # wait for Enter, also with --auto
      - say: "A line shown only in the director's window"
"""
from __future__ import annotations

import argparse
import json
import os
import re
import select
import shlex
import subprocess
import sys
import termios
import time
import tty
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
STATE = HERE / ".state.json"
PROGRESS = HERE / ".progress.json"
NOW = HERE / ".now.json"            # the step in hand, for the sequence diagram page
PROMPT_END = "$"


class Stop(Exception):
    pass


SESSION = "smg-demo"      # set from hosts.yaml in main()
_writer = None            # the director's own tmux client, see writer()


def writer() -> str:
    """The name of a writable tmux client of the session. tmux (3.4 and later) refuses
    send-keys when the client it would act for is read-only, and the window the audience
    watches is attached read-only. So the director attaches a client of its own, in control
    mode, which shows nothing and lasts as long as this run, and types through that."""
    global _writer
    if _writer is not None and _writer[0].poll() is None:
        return _writer[1]
    process = subprocess.Popen(["tmux", "-C", "attach-session", "-t", SESSION, "-f", "ignore-size"],
                               stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    name = f"client-{process.pid}"
    for _ in range(30):
        time.sleep(0.1)
        listed = subprocess.run(["tmux", "list-clients", "-t", SESSION, "-F", "#{client_name}"],
                                capture_output=True, text=True).stdout.split()
        if name in listed:
            _writer = (process, name)
            return name
    process.kill()
    return ""


def tmux(*args: str, check: bool = True) -> str:
    if args and args[0] == "send-keys":
        name = writer()
        if name:
            args = ("send-keys", "-c", name, *args[1:])
    try:
        done = subprocess.run(["tmux", *args], capture_output=True, text=True, timeout=15)
    except subprocess.TimeoutExpired:
        raise Stop(f"tmux did not answer ({' '.join(args[:3])}...). Is a pane scrolled back or showing a tmux menu?")
    if check and done.returncode != 0:
        raise Stop(f"tmux {' '.join(args[:3])}...: {done.stderr.strip()}")
    return done.stdout


class Keyboard:
    """Single key presses in the director's window during an automatic run: the space bar
    pauses and continues, q stops. A pause takes effect between steps; a command that is
    already running finishes first."""

    def __init__(self, enabled: bool, hosts: dict | None = None):
        self.enabled = enabled and sys.stdin.isatty()
        self.saved = None
        self.hosts = hosts or {}

    def __enter__(self):
        if self.enabled:
            self.saved = termios.tcgetattr(sys.stdin)
            tty.setcbreak(sys.stdin.fileno())
        return self

    def __exit__(self, *exc):
        self.restore()

    def restore(self):
        if self.saved is not None:
            termios.tcsetattr(sys.stdin, termios.TCSADRAIN, self.saved)

    def line(self, prompt: str) -> str:
        """Ask for a whole line (a pause step), with the terminal back to normal meanwhile."""
        self.restore()
        try:
            return input(prompt)
        finally:
            if self.saved is not None:
                tty.setcbreak(sys.stdin.fileno())

    def pressed(self, wait: float = 0.0) -> str:
        if not self.enabled or not select.select([sys.stdin], [], [], wait)[0]:
            return ""
        return os.read(sys.stdin.fileno(), 1).decode(errors="ignore")

    def breathe(self, seconds: float, number: int, found: dict | None = None) -> None:
        """Wait `seconds`, watching for the space bar, c, r and q."""
        if not self.enabled:
            time.sleep(seconds)
            return
        deadline = time.monotonic() + seconds
        paused = False
        while True:
            key = self.pressed(0.2 if paused else min(0.1, max(0.0, deadline - time.monotonic()))).lower()
            if key == " ":
                paused = not paused
                print("      PAUSED   space bar = continue, c = clear the panes, h = show host names, k = check connections, "
                      "r = reset and start again, q = stop" if paused else "      continuing", flush=True)
                deadline = time.monotonic()      # the result was on screen for the whole pause
            elif key == "c" and found:
                clear_panes(found)
            elif key == "h" and found:
                show_hostnames(found)
            elif key == "k" and found:
                reconnect(self.hosts, found, load_vars(self.hosts))
            elif key == "r":
                if confirm_reset(self.line):
                    raise Restart()
            elif key == "q":
                raise Stop(f"Stopped after step {number}. Continue with: --from {number + 1}")
            if not paused and time.monotonic() >= deadline:
                return


def load_hosts() -> dict:
    path = Path(os.environ.get("SMG_DEMO_HOSTS") or HERE / "hosts.yaml")
    if not path.exists():
        raise Stop(f"{path} is missing. Copy demo/hosts.example.yaml to demo/hosts.yaml and edit it.")
    return yaml.safe_load(path.read_text())


def load_vars(hosts: dict) -> dict:
    values = {k: str(v) for k, v in (hosts.get("vars") or {}).items()}
    if STATE.exists():
        values.update(json.loads(STATE.read_text()))
    return values


def save_var(name: str, value: str) -> None:
    saved = json.loads(STATE.read_text()) if STATE.exists() else {}
    saved[name] = value
    STATE.write_text(json.dumps(saved, indent=2) + "\n")


def progress() -> dict:
    """{"done": [stage names that passed], "stage": the stage in hand, "step": its last step that passed}"""
    return json.loads(PROGRESS.read_text()) if PROGRESS.exists() else {"done": []}


def note_progress(stage: str, step: int, total: int) -> None:
    """Remember how far the demonstration has got. The preflight changes nothing, so it is not
    counted; a completed reset means nothing is installed any more."""
    if stage.startswith("00a"):
        return
    if stage.startswith(("00b", "p0")):               # the wipe has begun: what was recorded no longer holds
        for path in (PROGRESS, STATE, NOW):
            if path.exists():
                path.unlink()
        return
    now = progress()
    done = [name for name in now.get("done", []) if name != stage]
    if step == total:
        PROGRESS.write_text(json.dumps({"done": done + [stage]}, indent=2) + "\n")
    else:
        PROGRESS.write_text(json.dumps({"done": done, "stage": stage, "step": step}, indent=2) + "\n")


def fill(text: str, values: dict) -> str:
    def one(match):
        name = match.group(1)
        if name not in values:
            raise Stop(f"{{{{{name}}}}} has no value yet. It is captured by an earlier step, "
                       f"or set under vars: in demo/hosts.yaml.")
        return values[name]
    return re.sub(r"\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}\}", one, text)


# ---------------------------------------------------------------- panes

def panes(session: str) -> dict[str, str]:
    """{pane name: tmux pane id} for the session's named panes."""
    out = tmux("list-panes", "-s", "-t", session, "-F", "#{pane_id}\t#{@name}", check=False)
    return {name: pane for pane, _, name in (line.partition("\t") for line in out.splitlines()) if name}


def screen(pane: str) -> str:
    return tmux("capture-pane", "-p", "-J", "-t", pane, "-S", "-3000")


def prompt_state(name: str, text: str):
    """None while a command is running, otherwise the exit status the prompt shows (0 if none)."""
    lines = [line.rstrip() for line in text.splitlines() if line.strip()]
    if not lines:
        return None
    match = re.match(rf"^(?:\[exit (\d+)\] )?{re.escape(name)} .*\{PROMPT_END}$", lines[-1])
    if not match:
        return None
    return int(match.group(1) or 0)


def wait_prompt(name: str, pane: str, timeout: float):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        status = prompt_state(name, screen(pane))
        if status is not None:
            return status
        time.sleep(0.4)
    return None


def send_char(pane: str, char: str) -> None:
    # tmux reads an argument that is just ";" as its own command separator, even with -l,
    # so a semicolon is sent escaped.
    tmux("send-keys", "-t", pane, "-l", "--", "\\;" if char == ";" else char)


def type_together(jobs: list[tuple[str, str]], delay: float) -> None:
    """Type each (pane, text) one character at a time, all panes advancing together, then
    press Enter in all of them."""
    for pane, _ in jobs:
        leave_scrollback(pane)
    if delay <= 0:                         # no typing effect: each command arrives in one piece
        for pane, text in jobs:
            body, last = (text[:-1], text[-1:]) if text.endswith(";") else (text, "")
            if body:
                tmux("send-keys", "-t", pane, "-l", "--", body)
            if last:
                send_char(pane, last)
        jobs = [(pane, "") for pane, _ in jobs]
    for index in range(max(len(text) for _, text in jobs)):
        for pane, text in jobs:
            if index < len(text):
                send_char(pane, text[index])
        if delay > 0:
            time.sleep(delay)
    for pane, _ in jobs:
        tmux("send-keys", "-t", pane, "Enter")


def type_into(pane: str, text: str, delay: float) -> None:
    type_together([(pane, text)], delay)


def leave_scrollback(pane: str) -> None:
    """A pane someone scrolled back in (tmux copy mode) does not take typed text, and
    send-keys to it can hang. Return it to the live screen first."""
    if tmux("display-message", "-p", "-t", pane, "#{pane_in_mode}", check=False).strip() == "1":
        tmux("send-keys", "-t", pane, "-X", "cancel", check=False)
        time.sleep(0.2)


def ready(name: str, pane: str) -> bool:
    """Is the pane at an empty prompt? Text left on the prompt line (a stray key press in the
    recorded window) is erased and the pane looked at again."""
    leave_scrollback(pane)
    if prompt_state(name, screen(pane)) is not None:
        return True
    tmux("send-keys", "-t", pane, "C-u")
    time.sleep(0.3)
    return prompt_state(name, screen(pane)) is not None


def output_since(text: str, command: str) -> str:
    """The part of the pane's text that follows the last time `command` was typed."""
    key = command.splitlines()[0][:48]
    at = text.rfind(key)
    return text[at:] if at >= 0 else text


def shell_setup(name: str) -> str:
    # A plain, identical prompt in every pane: "<pane name> <directory> $". A failed command
    # puts "[exit N]" in front of the next prompt, which is how the director notices.
    return ("export BASH_SILENCE_DEPRECATION_WARNING=1; PROMPT_COMMAND='_e=$?'; "
            "PS1='$([ $_e -ne 0 ] && echo \"[exit $_e] \")\\[\\e[1;32m\\]" + name +
            "\\[\\e[0m\\] \\w \\$ '; cd; clear")


# ---------------------------------------------------------------- commands

def program(conf: dict | None) -> str:
    """A pane may run a program, not a shell: `Diagram: {program: "demo/director diagram --tui"}`.
    Nothing is typed into such a pane; the path is relative to the repository."""
    return (conf or {}).get("program", "")


def pane_command(conf: dict | None) -> str:
    """The command a pane runs: a plain bash here, or one on the pane's host over ssh. The
    keep-alive options make ssh give up on a dead connection within a minute, so a pane whose
    connection was lost ends (and can be reconnected) instead of sitting frozen."""
    if program(conf):
        return f"cd {shlex.quote(str(HERE.parent))} && exec {program(conf)}"
    ssh = (conf or {}).get("ssh")
    shell = "bash --norc --noprofile"
    if ssh:
        return f"ssh -t -o ServerAliveInterval=15 -o ServerAliveCountMax=3 {ssh} {shell}"
    return f"env BASH_SILENCE_DEPRECATION_WARNING=1 {shell}"


def local(command: str, timeout: float = 30) -> tuple[bool, str]:
    """Run a command on this machine, outside the panes. Returns (succeeded, its last line)."""
    try:
        done = subprocess.run(["bash", "-c", command], capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return False, "no answer"
    lines = [line for line in (done.stdout + done.stderr).splitlines() if line.strip()]
    return done.returncode == 0, (lines[-1].strip() if lines else "")


def reconnect(hosts: dict, found: dict, values: dict, fresh: bool = False) -> bool:
    """Reopen the SSH tunnels, reconnect panes whose connection was lost, and report on the
    services. Returns False if a pane could not be brought back."""
    print()
    for tunnel in hosts.get("tunnels") or []:
        if tunnel.get("close"):
            local(fill(tunnel["close"], values))
        ok, said = local(fill(tunnel["open"], values), 40)
        ok = ok and (not tunnel.get("check") or local(fill(tunnel["check"], values))[0])
        print(f"  {'reopened' if ok else 'FAILED  '}     tunnel: {tunnel.get('name', '')}" + ("" if ok else f"   ({said})"))
    good = True
    for name, conf in hosts["panes"].items():
        pane = found.get(name)
        if pane is None:
            print(f"  MISSING      pane {name}")
            good = False
            continue
        dead = tmux("display-message", "-p", "-t", pane, "#{pane_dead}", check=False).strip() == "1"
        if not dead and not (fresh and (conf or {}).get("ssh")):
            leave_scrollback(pane)
            print(f"  connected    pane {name}")
            continue
        tmux("respawn-pane", "-k", "-t", pane, pane_command(conf))
        time.sleep(1.0)
        if program(conf):
            print(f"  restarted    pane {name}")
            continue
        tmux("send-keys", "-t", pane, "-l", "--", shell_setup(name))
        tmux("send-keys", "-t", pane, "Enter")
        if wait_prompt(name, pane, 25) is None:
            print(f"  FAILED       pane {name}: no prompt (is the host reachable? is the ssh key loaded: ssh-add)")
            good = False
            continue
        print(f"  reconnected  pane {name}")
        if (conf or {}).get("resume"):
            type_into(pane, fill(conf["resume"], values), 0)
    checks = hosts.get("health") or []
    if checks:
        print()
    for check in checks:
        ok, said = local(fill(check["run"], values), float(check.get("timeout", 30)))
        print(f"  {'ok ' if ok else 'NO '}  {check['name']}" + (f"   {said[:90]}" if said and (not ok or check.get("show")) else ""))
    print()
    return good


def cmd_connect(args, hosts) -> None:
    found = session_panes(hosts)
    fit(hosts)
    if not reconnect(hosts, found, load_vars(hosts), fresh=args.fresh):
        raise Stop("Not every pane could be reconnected.")
    print("Continue where you were: demo/director status")


COLORS = ["colour39", "colour214", "colour170", "colour40"]     # blue, orange, purple, green


def style_borders(session: str) -> None:
    """Heavy yellow dividers, and each pane's name as a bold label in the pane's own colour."""
    tmux("set-option", "-w", "-t", session, "pane-border-lines", "heavy", check=False)
    tmux("set-option", "-w", "-t", session, "pane-border-style", "fg=colour226")
    tmux("set-option", "-w", "-t", session, "pane-active-border-style", "fg=colour226")
    tmux("set-option", "-w", "-t", session, "pane-border-format",
         "#[fg=colour16,bg=#{@color},bold]  #{@name}  #[default]")


def fit(hosts) -> None:
    """Make the session as large as the window that watches it (the largest attached client),
    and give the panes their shares again. Without a watching window nothing changes."""
    session = hosts.get("session", "smg-demo")
    out = tmux("list-clients", "-t", session, "-F", "#{client_width} #{client_height} #{client_control_mode}", check=False)
    sizes = [(int(w), int(h)) for w, h, control in (line.split() for line in out.splitlines()) if control == "0"]
    if not sizes:
        return
    width, height = max(sizes)
    tmux("set-option", "-w", "-t", session, "window-size", "manual", check=False)
    tmux("resize-window", "-t", session, "-x", str(width), "-y", str(height), check=False)
    found = panes(session)
    top = hosts.get("top", list(hosts["panes"])[:-1])
    bottom = hosts.get("bottom", list(hosts["panes"])[-1])
    share = str(hosts.get("bottom_height", "45%"))
    rows = int(height * float(share.rstrip("%")) / 100) if share.endswith("%") else int(share)
    if bottom in found:
        tmux("resize-pane", "-t", found[bottom], "-y", str(rows), check=False)
    for name in top[:-1]:
        if name in found:
            tmux("resize-pane", "-t", found[name], "-x", str(width // len(top)), check=False)


def cmd_fit(args, hosts) -> None:
    fit(hosts)
    session = hosts.get("session", "smg-demo")
    print(tmux("list-panes", "-s", "-t", session, "-F", "  #{@name}: #{pane_width} x #{pane_height}", check=False).rstrip())


def cmd_layout(args, hosts) -> None:
    session = hosts.get("session", "smg-demo")
    if subprocess.run(["tmux", "has-session", "-t", session], capture_output=True).returncode == 0:
        raise Stop(f"The tmux session '{session}' already exists. Attach to it with: tmux attach -t {session}\n"
                   f"To start again: demo/director close")
    conf = hosts["panes"]
    order = list(conf)

    def start(name: str) -> str:
        return pane_command(conf[name])

    top = hosts.get("top", order[:-1])
    bottom = hosts.get("bottom", order[-1])
    ids = {}
    first = top[0]
    ids[first] = tmux("new-session", "-d", "-s", session, "-x", "240", "-y", "64", "-c", str(Path.home()),
                      "-P", "-F", "#{pane_id}", start(first)).strip()
    tmux("set-option", "-t", session, "status", "off")
    tmux("set-option", "-t", session, "default-terminal", "screen-256color", check=False)
    tmux("set-option", "-w", "-t", session, "remain-on-exit", "on")
    tmux("set-option", "-w", "-t", session, "window-size", "manual", check=False)   # clients do not resize it
    tmux("set-option", "-w", "-t", session, "pane-border-status", "top")
    style_borders(session)
    ids[bottom] = tmux("split-window", "-v", "-l", str(hosts.get("bottom_height", "45%")), "-t", ids[first], "-c", str(Path.home()),
                       "-P", "-F", "#{pane_id}", start(bottom)).strip()
    previous = first
    for name in top[1:]:
        ids[name] = tmux("split-window", "-h", "-t", ids[previous], "-c", str(Path.home()),
                         "-P", "-F", "#{pane_id}", start(name)).strip()
        previous = name
    for name in top[:-1]:
        tmux("resize-pane", "-t", ids[name], "-x", str(240 // len(top)))
    for number, name in enumerate(order):
        pane = ids[name]
        tmux("set-option", "-p", "-t", pane, "@name", name)
        tmux("set-option", "-p", "-t", pane, "@color", (conf[name] or {}).get("color") or COLORS[number % len(COLORS)])
    time.sleep(1.0)
    failed = []
    shells = {name: pane for name, pane in ids.items() if not program(conf[name])}
    for name, pane in shells.items():
        tmux("send-keys", "-t", pane, "-l", "--", shell_setup(name))
        tmux("send-keys", "-t", pane, "Enter")
    for name, pane in shells.items():
        ok = wait_prompt(name, pane, 25) is not None
        print(f"  {'ready ' if ok else 'FAILED'}  {name}")
        if not ok:
            failed.append(name)
    print(f"\nWatch the panes in another window:  tmux attach -r -t {session}")
    if failed:
        raise Stop("No prompt in: " + ", ".join(failed) + ". Attach and look at the pane. The usual causes: "
                   "the ssh key is not loaded (ssh-add), the host does not accept the key (ssh-copy-id), "
                   "or the host is unknown (log in once by hand).")
    print("\nPreflight: every site has what the demonstration needs.")
    run_stage(stage_file("00a"), ids, load_vars(hosts), args, auto=True)


def cmd_check(args, hosts) -> None:
    session = hosts.get("session", "smg-demo")
    found = panes(session)
    if not found:
        raise Stop(f"No tmux session '{session}'. Create it with: demo/director layout")
    bad = 0
    for name in hosts["panes"]:
        if name not in found:
            print(f"  MISSING  {name}")
            bad += 1
            continue
        if program(hosts["panes"][name]):
            print(f"  program   {name}")
            continue
        status = prompt_state(name, screen(found[name]))
        print(f"  {'ready  ' if status is not None else 'BUSY   '}  {name}" +
              ("" if status is not None else "   (a command is running, or the shell has gone)"))
        bad += status is None
    if bad:
        raise Stop("Not every pane is ready.")


def stage_files(track: str = "all") -> list[Path]:
    """The stage files: the full demonstration (stages/), the short one (stages/short/), or both."""
    full = sorted((HERE / "stages").glob("*.yaml"))
    short = sorted((HERE / "stages" / "short").glob("*.yaml"))
    return {"full": full, "short": short}.get(track, full + short)


def short_phases() -> list[Path]:
    return [p for p in stage_files("short") if not p.name.startswith("p0")]


def stage_file(which: str) -> Path:
    files = stage_files()
    matches = [f for f in files if f.name == which or f.stem == which or f.name.startswith(which)]
    if len(matches) != 1:
        raise Stop(f"'{which}' names {len(matches)} stage files. See: demo/director list")
    return matches[0]


def cmd_list(args, hosts) -> None:
    for track, name in (("full", "The full demonstration"), ("short", "The short demonstration (demo/director run short)")):
        print(f"\n{name}")
        for path in stage_files(track):
            stage = yaml.safe_load(path.read_text())
            print(f"  {path.stem:28} {stage.get('title', '')}   ({len(stage.get('steps') or [])} steps)")


def members(step: dict) -> list[dict]:
    """The commands of a step, one per pane. `panes:` runs the same command in several
    panes; `together:` runs a different command in each."""
    if "together" in step:
        return list(step["together"])
    if "panes" in step:
        return [{**{k: v for k, v in step.items() if k != "panes"}, "pane": name} for name in step["panes"]]
    return [step]


def describe(step: dict) -> str:
    """The command lines of a step, as shown in the director's window."""
    if "together" in step:
        return "\n".join(f"      [{m['pane']}] $ {m['run']}" for m in step["together"])
    where = ", ".join(step["panes"]) if "panes" in step else step.get("pane", "")
    if "run" in step:
        return f"      [{where}] $ {step['run']}"
    if "keys" in step:
        return f"      [{where}] keys {step['keys']}"
    if "pause" in step:
        return f"      PAUSE: {step['pause']}"
    return ""


GREEN, PLAIN = "\033[1;32m", "\033[0m"


def heading(number: int, total: int, step: dict) -> str:
    """A blank line, then '#### 3/16 what the step does' in green, then the command."""
    text = step.get("desc") or step.get("say") or step.get("note") or step.get("pause") or ""
    lines = f"\n{GREEN}#### {number}/{total} {text}{PLAIN}"
    command = describe(step)
    return lines + ("\n" + command if command else "")


def run_step(step: dict, found: dict, values: dict, args) -> None:
    if "say" in step or "pause" in step or "note" in step:
        return
    group = members(step)
    if step.get("skip_missing_panes"):
        group = [member for member in group if member["pane"] in found]
        if not group:
            print("      skipped: this layout has no such pane")
            return
    for member in group:
        if member["pane"] not in found:
            raise Stop(f"There is no pane named '{member['pane']}'.")
    if "keys" in step:
        # One key at a time. A pause after each lets a loop that restarts its command reach
        # its sleep, where a second C-c ends it.
        for key in str(step["keys"]).split():
            for member in group:
                tmux("send-keys", "-t", found[member["pane"]], key)
            time.sleep(0.5)
        time.sleep(float(step.get("hold", 1)))
        return
    for member in group:
        if not ready(member["pane"], found[member["pane"]]):
            raise Stop(f"Pane '{member['pane']}' is not at a prompt. A command is still running there.")
    retry = step.get("retry") or {}
    attempts = int(retry.get("times", 1))
    for attempt in range(1, attempts + 1):
        problems = run_once(group, found, values, args, last=attempt == attempts)
        if not problems:
            return
        if attempt == attempts:
            raise Stop("\n".join(problems))
        print(f"      not yet (attempt {attempt} of {attempts}); again in {retry.get('every', 10)} s")
        time.sleep(float(retry.get("every", 10)))


def run_once(group: list[dict], found: dict, values: dict, args, last: bool) -> list[str]:
    """Type every member's command at the same time and wait for all of them. Returns what
    went wrong, one line for each pane; an empty list means every pane passed."""
    commands = {m["pane"]: fill(m["run"], values) for m in group}
    fresh = [found[m["pane"]] for m in group if m.get("clear_first")]
    for pane in fresh:      # cleared before typing, so the command stays on screen above its output
        tmux("send-keys", "-t", pane, "-l", "--", "clear")
        tmux("send-keys", "-t", pane, "Enter")
    if fresh:
        time.sleep(0.4)
        for pane in fresh:
            tmux("clear-history", "-t", pane)
    type_together([(found[m["pane"]], commands[m["pane"]]) for m in group], args.type_delay)
    time.sleep(0.5)
    started = time.monotonic()
    problems = []
    for member in group:
        name, pane, command = member["pane"], found[member["pane"]], commands[member["pane"]]
        label = f"[{name}] " if len(group) > 1 else ""
        expect = fill(member["expect"], values) if member.get("expect") else None
        remaining = max(1.0, float(member.get("timeout", 60)) - (time.monotonic() - started))
        if member.get("background"):
            deadline = time.monotonic() + remaining
            output = output_since(screen(pane), command)
            while expect and not re.search(expect, output) and time.monotonic() < deadline:
                time.sleep(0.5)
                output = output_since(screen(pane), command)
            status = 0
        else:
            status = wait_prompt(name, pane, remaining)
            if status is None:
                raise Stop(f"{label}No prompt after {float(member.get('timeout', 60)):.0f} s. "
                           f"The command is still running in pane '{name}'.")
            output = output_since(screen(pane), command)
        fail_ok = member.get("fail_ok")
        if status != 0 and not fail_ok:
            problems.append(f"{label}The command exited with status {status}.")
        elif fail_ok and status == 0 and fail_ok != "maybe":
            problems.append(f"{label}The command was expected to fail and did not.")
        elif expect and not re.search(expect, output):
            problems.append(f"{label}The output does not contain what this step expects: {expect}")
        else:
            for var, pattern in (member.get("capture") or {}).items():
                hits = re.findall(pattern, output)
                if not hits:
                    problems.append(f"{label}Nothing in the output matches the pattern for {{{{{var}}}}}: {pattern}")
                    continue
                value = hits[-1] if isinstance(hits[-1], str) else hits[-1][0]
                values[var] = value
                save_var(var, value)
                print(f"      captured {var} = {value}")
    return problems


class Restart(Exception):
    """Raised when the person asks for a reset: wipe every site and begin again."""


def show_hostnames(found: dict) -> None:
    """Type `hostname` into every pane that is at a prompt, so the audience sees which machine
    each pane is (a pane following a log is left)."""
    for name, pane in found.items():
        if ready(name, pane):
            tmux("send-keys", "-t", pane, "-l", "--", "hostname")
            tmux("send-keys", "-t", pane, "Enter")
    time.sleep(0.4)


def clear_panes(found: dict) -> None:
    """Clear the screen of every pane that is at a prompt (a pane following a log is left)."""
    for name, pane in found.items():
        if ready(name, pane):
            tmux("send-keys", "-t", pane, "-l", "--", "clear")
            tmux("send-keys", "-t", pane, "Enter")
    time.sleep(0.4)
    for name, pane in found.items():
        if prompt_state(name, screen(pane)) is not None:
            tmux("clear-history", "-t", pane)


def confirm_reset(ask) -> bool:
    reset = yaml.safe_load(stage_file("00b").read_text())
    print("\n" + (reset.get("confirm") or "This removes the installation from every site."))
    return ask("Type yes to reset every site and start again: ").strip().lower() == "yes"


def run_stage(path: Path, found: dict, values: dict, args, start: int = 1, auto: bool = False,
              ask_first: bool = True, undo: bool = False) -> None:
    """Run a stage's steps, or with undo=True its `undo:` steps, which take the sites back to
    where they were before the stage."""
    stage = yaml.safe_load(path.read_text())
    steps = stage.get("undo" if undo else "steps") or []
    if stage.get("skip_missing_panes"):
        steps = [{**step, "skip_missing_panes": True} for step in steps]
    title = ("Undo of " if undo else "") + stage.get("title", path.stem)
    stage = {**stage, "title": title}
    print(f"\n{title}   ({len(steps)} steps, {'automatic' if auto else 'manual'})\n")
    if stage.get("confirm") and ask_first:
        print(stage["confirm"])
        if input("Type yes to continue: ").strip().lower() != "yes":
            raise Stop("Not confirmed.")
    if auto:
        print("Space bar = pause and continue, c = clear the panes, h = show host names, k = check connections, "
              "r = reset every site and start again, q = stop.\nA key takes effect when the current step ends.\n")
    with Keyboard(auto, getattr(args, 'hosts', None)) as keys:
        for number, step in enumerate(steps, 1):
            if number < start:
                continue
            print(heading(number, len(steps), step), flush=True)

            def mark(state: str) -> None:      # for the sequence diagram: waiting, running, done
                undo or NOW.write_text(json.dumps({"stage": path.stem, "step": number, "state": state}))
            mark("running" if auto or "pause" in step else "waiting")
            if "pause" in step:
                keys.line("      press Enter when done ")
            if "pause" in step or "say" in step or "note" in step:
                mark("done")
                undo or note_progress(path.stem, number, len(steps))
                continue
            while not auto:
                answer = input("      Enter = run, s = skip, c = clear the panes, h = show host names, k = check connections, "
                               "r = reset and start again, q = quit: ").strip().lower()
                if answer == "k":
                    reconnect(args.hosts, found, values)
                    continue
                if answer == "c":
                    clear_panes(found)
                    continue
                if answer == "h":
                    show_hostnames(found)
                    continue
                if answer == "r":
                    if confirm_reset(input):
                        raise Restart()
                    continue
                break
            if not auto and answer == "q":
                raise Stop(f"Stopped before step {number}. Continue with: --from {number}")
            if not auto and answer == "s":
                undo or note_progress(path.stem, number, len(steps))
                continue
            mark("running")
            try:
                run_step(step, found, values, args)
            except Stop as problem:
                raise Stop(f"Step {number} failed: {problem}\n"
                           f"Fix it, then continue with: demo/director run {path.stem} --from {number}")
            print("      ok", flush=True)
            mark("done")
            undo or note_progress(path.stem, number, len(steps))
            if auto:
                keys.breathe(float(step.get("hold", args.hold)) * getattr(args, "hold_scale", 1.0), number, found)
    print(f"\n{stage.get('title', path.stem)}: all steps passed.")


def reset_and_restart(found: dict, values: dict, args) -> Path:
    """Run the reset stage without stopping, forget captured values, and name the first stage."""
    run_stage(stage_file("00b"), found, values, args, auto=True, ask_first=False)
    if STATE.exists():
        STATE.unlink()
    values.clear()
    clear_panes(found)
    return next(p for p in stage_files("full") if not p.name.startswith("00"))


def session_panes(hosts) -> dict:
    session = hosts.get("session", "smg-demo")
    found = panes(session)
    if not found:
        raise Stop(f"No tmux session '{session}'. Create it with: demo/director layout")
    return found


def prepare(found: dict, values: dict, args) -> None:
    """Wipe every site and put back what the short demonstration does not show."""
    for path in (PROGRESS, STATE, NOW):                    # the wipe begins: what was recorded no longer holds
        if path.exists():
            path.unlink()
    values.clear()
    values.update(load_vars(args.hosts))              # captured tokens and fingerprints are gone
    run_stage(stage_file("p0"), found, values, args, auto=True, ask_first=False)
    PROGRESS.write_text(json.dumps({"done": [], "track": "short"}, indent=2) + "\n")


def cmd_prepare(args, hosts) -> None:
    found = session_panes(hosts)
    fit(hosts)
    stage = yaml.safe_load(stage_file("p0").read_text())
    print("\n" + stage.get("confirm", ""))
    if input("Type yes to continue: ").strip().lower() != "yes":
        raise Stop("Not confirmed.")
    prepare(found, {}, args)
    print("\nEvery site is ready. Start with: demo/director run short     (add --auto to run without stopping)")


def run_short(args, hosts, found) -> None:
    """The short demonstration: its phases one after another, from the first that has not passed."""
    values = load_vars(hosts)
    while True:
        now = progress()
        todo = [p for p in short_phases() if p.stem not in now.get("done", [])]
        if not todo:
            raise Stop("Every phase of the short demonstration has passed. To run it again: demo/director prepare")
        try:
            for path in todo:
                start = int(now.get("step", 0)) + 1 if now.get("stage") == path.stem else 1
                run_stage(path, found, values, args, start=start, auto=args.auto)
            print("\nThe short demonstration is complete.")
            return
        except Restart:
            prepare(found, values, args)
            values.update(load_vars(hosts))
            print("\nEvery site is ready. Starting again from the first phase.")


def cmd_run(args, hosts) -> None:
    found = session_panes(hosts)
    fit(hosts)
    if args.stage == "short":
        return run_short(args, hosts, found)
    path, start = stage_file(args.stage), args.start
    values = load_vars(hosts)
    if start == 1 and path.parent.name == "short" and path.stem in progress().get("done", []):
        print(f"\n{path.stem} has already been run to the end. The short phases have no undo: "
              f"to start again, run demo/director prepare")
        if not sys.stdin.isatty() or input("  a = run it again anyway, q = quit: ").strip().lower() != "a":
            raise Stop("Nothing was run.")
    elif start == 1 and path.stem in progress().get("done", []) and not path.name.startswith(("00", "p0")):
        # Most stages change the sites, so a second run starts from the wrong state and fails
        # part-way. Say so before anything is typed.
        print(f"\n{path.stem} has already been run to the end, and the sites are in the state it left.\n"
              f"Running it again from that state usually fails part-way.")
        answer = input(f"  u = undo it first, then run it (demo/director reset {path.stem[:2]})\n"
                       f"  a = run it again anyway\n  q = quit\nChoose: ").strip().lower() if sys.stdin.isatty() else "a"
        if answer == "u":
            later = sorted(n for n in progress().get("done", []) + [progress().get("stage") or ""] if n > path.stem)
            if later:
                raise Stop(f"A later stage is in place ({', '.join(later)}). Undo the latest first: "
                           f"demo/director reset {later[-1][:2]}")
            stage = yaml.safe_load(path.read_text())
            if not stage.get("undo"):
                raise Stop(f"{path.stem} has no undo steps.")
            run_stage(path, found, values, args, auto=True, undo=True)
            forget_stage(path.stem)
        elif answer != "a":
            raise Stop("Nothing was run.")
    while True:
        try:
            run_stage(path, found, values, args, start=start, auto=args.auto)
            return
        except Restart:
            if path.parent.name == "short":
                prepare(found, values, args)
                path, start = short_phases()[0], 1
            else:
                path, start = reset_and_restart(found, values, args), 1
            values.update(load_vars(hosts))
            print(f"\nEvery site is clean. Starting again from {path.stem}.")


def forget_stage(stage: str) -> None:
    now = progress()
    PROGRESS.write_text(json.dumps({"done": [n for n in now.get("done", []) if n != stage]}, indent=2) + "\n")


def cmd_reset(args, hosts) -> None:
    """reset all: wipe every site. reset NN: undo one stage, which must be the last one run."""
    found = session_panes(hosts)
    if args.what in ("all", None):
        if not confirm_reset(input):
            raise Stop("Not confirmed.")
        path = reset_and_restart(found, {}, args)
        print(f"\nEvery site is clean. Start again with: demo/director run {path.stem[:2]}")
        return
    path = stage_file(args.what)
    if path.name.startswith("00"):
        raise Stop("Stage 0 installs nothing, so there is nothing to undo. To wipe every site: demo/director reset all")
    stage = yaml.safe_load(path.read_text())
    now = progress()
    touched = now.get("done", []) + ([now["stage"]] if now.get("stage") else [])
    later = sorted(name for name in touched if name > path.stem)
    if later:
        raise Stop(f"{path.stem} cannot be reset while a later stage is in place: {', '.join(later)}.\n"
                   f"Reset the latest stage first (demo/director reset {later[-1][:2]}), or everything "
                   f"(demo/director reset all).")
    if path.stem not in touched:
        raise Stop(f"{path.stem} has not been run, so there is nothing to undo. See: demo/director status")
    if not stage.get("undo"):
        raise Stop(f"{path.stem} has no undo steps. To wipe every site: demo/director reset all")
    print(f"\nThis undoes {stage.get('title', path.stem)}:")
    for step in stage["undo"]:
        print(f"  - {step.get('desc', '')}")
    if input("Type yes to continue: ").strip().lower() != "yes":
        raise Stop("Not confirmed.")
    run_stage(path, found, load_vars(hosts), args, auto=True, undo=True)
    forget_stage(path.stem)
    print(f"\n{path.stem} is undone. Run it again with: demo/director run {path.stem[:2]}")


def cmd_clear(args, hosts) -> None:
    clear_panes(session_panes(hosts))


def cmd_status(args, hosts) -> None:
    """Which stages have passed, and the next command to run."""
    now = progress()
    done, in_hand, last = now.get("done", []), now.get("stage"), int(now.get("step", 0))
    touched = done + ([in_hand] if in_hand else [])
    short = short_phases()
    track = "short" if now.get("track") == "short" or any(p.stem in touched for p in short) else "full"
    files = short if track == "short" else [p for p in stage_files("full") if not p.name.startswith("00")]
    print("The short demonstration" if track == "short" else
          "The full demonstration   (the short one starts with: demo/director prepare)")
    following = None
    for path in files:
        stage = yaml.safe_load(path.read_text())
        steps = stage.get("steps") or []
        if path.stem in done:
            state = "passed"
        elif path.stem == in_hand:
            state = f"at step {last} of {len(steps)}"
            following = following or (path, steps, last + 1)
        else:
            state = "not run"
            following = following or (path, steps, 1)
        print(f"  {state:18} {path.stem:26} {stage.get('title', '')}")
    if not done and not in_hand:
        print("\nThe sites are prepared: nothing of smg is installed, and the build environments are in place."
              if track == "short" else "\nNothing is installed (or nothing has been run since the last reset).")
    if following is None:
        print("\nEvery phase has passed. To run the short demonstration again: demo/director prepare" if track == "short"
              else "\nEvery stage has passed.")
        return
    path, steps, number = following
    print(f"\nNext: step {number} of {len(steps)} in {path.stem}")
    print(heading(number, len(steps), steps[number - 1]).lstrip("\n"))
    resume = "" if number == 1 else f" --from {number}"
    print(f"\nRun it with:  demo/director run {path.stem[:2]}{resume}        (add --auto to run without stopping)")
    if track == "short":
        print("Or every remaining phase, one after another:  demo/director run short")


def cmd_vars(args, hosts) -> None:
    for name, value in sorted(load_vars(hosts).items()):
        print(f"  {name:20} {value}")


def director_now(hosts) -> dict:
    """The step the director is on, and the authority's log as the CA-Log pane shows it."""
    now = json.loads(NOW.read_text()) if NOW.exists() else {}
    pane = panes(hosts.get("session", "smg-demo")).get("CA-Log")
    lines = []
    if pane:
        text = tmux("capture-pane", "-p", "-J", "-t", pane, "-S", "-300", check=False)
        lines = [line.rstrip() for line in text.splitlines() if line.startswith("# ")][-200:]
    # Only this run's authority: the pane may still show the log of the one before the wipe.
    starts = [i for i, line in enumerate(lines) if line.split(" ")[2:3] in (["CREATED"], ["STARTED"])]
    if starts:
        first = starts[-1]
        lines = lines[first - 1 if first and lines[first - 1].split(" ")[2:3] == ["CREATED"] else first:]
    if not now.get("stage") or now["stage"].startswith(("p0", "s1", "00", "01", "02")):
        lines = []                                    # no authority exists yet in this run
    return {**now, "log": lines}


def cmd_diagram(args, hosts) -> None:
    """Show the sequence diagram of the short track. In the terminal with --tui (a tmux pane
    or a window of its own), otherwise serve demo/sequence.html on this machine only. The page asks for /now and moves to the
    step the director is on."""
    if args.tui:
        import sequence_tui
        return sequence_tui.run(json.loads((HERE / "sequence.json").read_text()), lambda: director_now(hosts),
                                show_log=not args.no_log)
    import http.server
    import webbrowser

    class Page(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            path = self.path.split("?")[0]
            if path == "/now":
                body, kind = json.dumps(director_now(hosts)).encode(), "application/json"
            elif path == "/sequence.json":
                body, kind = (HERE / "sequence.json").read_bytes(), "application/json"
            elif path in ("/", "/sequence.html"):
                body, kind = (HERE / "sequence.html").read_bytes(), "text/html; charset=utf-8"
            else:
                return self.send_error(404)
            self.send_response(200)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", args.port), Page)
    url = f"http://127.0.0.1:{args.port}/"
    print(f"Sequence diagram at {url}   (Ctrl-C stops it)")
    args.no_open or webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print()


def cmd_close(args, hosts) -> None:
    tmux("kill-session", "-t", hosts.get("session", "smg-demo"), check=False)
    print("Session closed.")


def main() -> None:
    parser = argparse.ArgumentParser(prog="demo/director", description=__doc__.split("\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("layout").set_defaults(func=cmd_layout)
    sub.add_parser("check").set_defaults(func=cmd_check)
    sub.add_parser("fit").set_defaults(func=cmd_fit)
    sub.add_parser("list").set_defaults(func=cmd_list)
    sub.add_parser("status").set_defaults(func=cmd_status)
    sub.add_parser("vars").set_defaults(func=cmd_vars)
    sub.add_parser("close").set_defaults(func=cmd_close)
    sub.add_parser("clear").set_defaults(func=cmd_clear)
    prepare_command = sub.add_parser("prepare")
    prepare_command.set_defaults(func=cmd_prepare)
    diagram = sub.add_parser("diagram")
    diagram.add_argument("--port", type=int, default=8760)
    diagram.add_argument("--no-open", action="store_true", help="do not open the browser")
    diagram.add_argument("--tui", action="store_true", help="draw it in this terminal instead of the browser")
    diagram.add_argument("--no-log", action="store_true", help="with --tui: start without the authority's log")
    diagram.set_defaults(func=cmd_diagram)
    connect = sub.add_parser("connect")
    connect.add_argument("--fresh", action="store_true",
                         help="reconnect every ssh pane, also those that still look connected")
    connect.set_defaults(func=cmd_connect)
    reset = sub.add_parser("reset")
    reset.add_argument("what", nargs="?", help="'all', or a stage number to undo just that stage, e.g. 02")
    reset.set_defaults(func=cmd_reset, auto=True)
    run = sub.add_parser("run")
    run.add_argument("stage", help="a stage file's name or its leading characters (01, s2), or 'short' "
                                   "for every phase of the short demonstration in turn")
    run.add_argument("--auto", action="store_true", help="do not stop between steps")
    run.add_argument("--from", dest="start", type=int, default=1, metavar="N", help="start at step N")
    run.set_defaults(func=cmd_run)
    for command in (run, reset, prepare_command):          # pacing: the same options with and without --auto
        command.add_argument("--type-delay", type=float, default=None, metavar="SECONDS",
                             help="pause between typed characters (default 0.02, or type_delay in "
                                  "hosts.yaml; 0 types at once)")
        command.add_argument("--hold", type=float, default=None, metavar="SECONDS",
                             help="pause between steps of an automatic run, for steps that do not set "
                                  "their own (default 2, or hold in hosts.yaml)")
        command.add_argument("--hold-scale", type=float, default=1.0, metavar="FACTOR",
                             help="multiply every pause between steps, including those a step sets "
                                  "itself: 0.5 halves them, 0 removes them")
    args = parser.parse_args()
    try:
        hosts = load_hosts()
        global SESSION
        SESSION = hosts.get("session", "smg-demo")
        if args.command == "prepare" and args.type_delay is None:
            args.type_delay = 0.0                 # off camera: no typing effect unless asked for
        if getattr(args, "type_delay", None) is None:
            args.type_delay = float(hosts.get("type_delay", 0.02))
        if getattr(args, "hold", None) is None:
            args.hold = float(hosts.get("hold", 2.0))
        args.hosts = hosts
        args.func(args, hosts)
    except Stop as problem:
        sys.exit(f"\n{problem}")
    except KeyboardInterrupt:
        sys.exit("\nInterrupted. The panes are left as they are.")


if __name__ == "__main__":
    main()
