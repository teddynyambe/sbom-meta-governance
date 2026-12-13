# Demo director

Runs the whole demonstration from one terminal, for recording. It types each command into a
tmux pane, one pane per site, waits for the shell prompt to come back, and checks the output
before it goes on. The panes are real shells: the commands run on the real sites.

What each stage shows, and the terms it uses, are explained in [WALKTHROUGH.md](WALKTHROUGH.md).
The commands with their expected output are in [docs/DEMO.md](../docs/DEMO.md). This page is
about driving the stages.

## The three sites

| Pane | Role | Builds |
|---|---|---|
| `Daily-Server` | platform supplier, and host of the certificate authority | the vehicle computer's OS image with Yocto (bash, openssl, python3-can) |
| `Kali-Demo` | telematics supplier | `libj1939dec` (C) and `telematics-agent` (Python) |
| `Mac` | fleet integrator; the director runs here | `ota-agent` (C) |

A fourth pane, `CA-Log`, follows the authority's log.

## Set up once

1. Install tmux on the machine that runs the director, and make sure it can `ssh` to the
   other two sites without a password prompt (an agent with the key loaded).
2. Install the director's own Python environment: `make install` in the repository root.
3. Copy `hosts.example.yaml` to `hosts.yaml` and put in your host names and addresses.
   `hosts.yaml` is not tracked by git.
4. Create the panes and check them:

   ```bash
   demo/director layout
   demo/director check
   ```

5. In a second terminal window, watch the panes. This is the window to record:

   ```bash
   tmux attach -r -t smg-demo      # -r: read-only, so a stray key cannot land in a pane
   ```

## The stages

Run them in order. Each one starts from the state the one before it left.

| Stage | What it shows |
|---|---|
| `00a-check` | every pane answers (changes nothing) |
| `00b-reset` | removes the installation from every site, to start from nothing |
| `01-install` | clone, install smg and the graph viewer, build the applications |
| `02-build-environments` | `smg init` at each site, with the adapter for its build; daemons start |
| `03-authority` | the root of trust, as a service on Daily-Server; its fingerprint |
| `04-enrolment` | one-time tokens, a refused request, three sites join, peers come from the directory |
| `05-federation` | signed SBOMs for cross-site dependencies were fetched without being asked for |
| `06-upgrade-adopted` | the supplier builds bash 5.2.37; both consumers are offered it and adopt |
| `07-cve-declined` | the supplier builds bash 5.1; the offer carries CVE-2022-3715; both decline |
| `08-local-change` | Kali changes its library: drift, the Mac sees it; the OTA agent refuses a tampered update and rolls back an unhealthy one |
| `09-remediation-revocation` | the supplier builds the fixed bash again; the authority revokes a site |

Stages 6, 7 and 9 rebuild bash with bitbake, which takes a few minutes each.

## Commands

```bash
demo/director status            # which stages have passed, and the next command
demo/director run 06            # step by step: Enter runs the next step
demo/director run 06 --auto     # without stopping
demo/director run 06 --from 4   # start at step 4
demo/director reset 06          # undo the latest stage, so it can be run again
demo/director reset all         # remove everything from every site
demo/director connect           # after a break: reopen SSH tunnels, reconnect panes, report on services
demo/director clear             # clear every pane
demo/director vars              # captured values (tokens, the root fingerprint)
demo/director close             # end the tmux session
```

Pacing, for `run` and `reset`: `--type-delay 0.005` (seconds between typed characters) and
`--hold 4` (seconds a result stays on screen in an automatic run). Both can be set once in
`hosts.yaml`.

Keys in the director's window while a stage runs:

| Mode | Keys |
|---|---|
| step by step | Enter = run the step, `s` = skip it, `c` = clear the panes, `k` = check connections, `r` = reset every site and start again, `q` = quit |
| `--auto` | space bar = pause and continue, `c`, `k`, `r` as above, `q` = stop |

What each step is for is printed in the director's window in green, as `#### 3/8 ...`.
Nothing but commands is typed into the panes.

## Things to know

- **A stage that has passed cannot simply be run again.** The sites are in the state it left,
  so its steps find nothing to change. The director says so and offers to undo the stage
  first. Only the latest stage can be undone: `reset 06` is refused while stage 7 is in place.
- **A step that fails stops the run.** Fix the cause, then continue with the `--from` line the
  director prints.
- **After a long break** ssh sessions and tunnels may have gone. Press `k`, or run
  `demo/director connect`.
- **Browser steps.** Stages 5, 6 and 7 stop at a pause and say what to look at or press in
  the graph viewer; Enter continues.
- **Networks that drop TLS between sites.** `hosts.yaml` can name SSH tunnels (`tunnels:`) and
  the address a site uses for a peer through one. The stages reopen a tunnel that has dropped.

## Writing a stage

A stage is a YAML file in [stages/](stages/). The options for a step (`expect`, `capture`,
`retry`, `together`, `pause`, ...) are listed at the top of [director.py](director.py). Give
every stage an `undo:` list that returns the sites to the state the previous stage left.
