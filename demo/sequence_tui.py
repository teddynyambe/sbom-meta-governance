"""The sequence diagram of the short track, drawn in the terminal (demo/director diagram --tui).

The same data as the browser page (demo/sequence.json). It follows the step the director is
on, and lights each authority log word (CSR, ISSUED, ...) when its line appears in the CA-Log
pane.

Keys: up/down or j/k = step, PgUp/PgDn = scroll, a = every step, f = follow the director,
l = the log at the bottom, q = quit.
"""
from __future__ import annotations

import curses
import time

CHIP = {"CREATED": "green", "STARTED": "green", "ISSUED": "green", "JOINED": "green",
        "REFUSED": "red", "REVOKED": "red", "TOKEN": "yellow", "CSR": "yellow",
        "CONNECTED": "cyan", "DIRECTORY": "cyan", "ROOT": "cyan"}
BY_SITE = ("CSR", "ISSUED", "REFUSED", "JOINED")      # log words whose line names the site
ORDER = ("K", "M", "D", "CA")
CHIP_COLS = 18                                        # room right of the authority's lifeline
HEAD_ROWS = 4                                         # title line + lifeline heads
LOG_ROWS = 7


class Canvas:
    """Rows of cells, each cell a (character, style) pair; built once per terminal width."""

    def __init__(self, width: int):
        self.width = width
        self.rows: list[list[tuple[str, str]]] = []
        self.step_of: list[int] = []                  # step index of each row, -1 for none

    def row(self, step: int) -> int:
        self.rows.append([(" ", "")] * self.width)
        self.step_of.append(step)
        return len(self.rows) - 1

    def put(self, r: int, x: int, text: str, style: str = "") -> None:
        cells = self.rows[r]
        for i, ch in enumerate(text):
            if 0 <= x + i < self.width:
                cells[x + i] = (ch, style)


def positions(width: int) -> dict[str, int]:
    left, right = 10, width - CHIP_COLS - 2
    span = (right - left) / 3
    return {key: int(left + i * span) for i, key in enumerate(ORDER)}


def build(data: dict, width: int):
    """Lay the diagram out for this width. Returns the canvas, the steps
    [(id, label, first row, last row)] and the log chips [(row, x, word, site, nth)]."""
    xs = positions(width)
    sites = {key: life["site"] for key, life in data["lifelines"].items()}
    canvas, steps, chips, counted = Canvas(width), [], [], {}
    chip_x = xs["CA"] + 2
    lane_end = width - 1          # a label row has no log words, so a label may run to the edge

    def lifelines(r: int) -> None:
        for key in ORDER:
            canvas.put(r, xs[key], "│", "life")

    for phase in data["phases"]:
        r = canvas.row(-1)
        canvas.put(r, 0, "┌─ " + phase["title"] + " " + "─" * width, "frame")
        for index, step in enumerate(phase["steps"]):
            number = len(steps)
            first = canvas.row(number)
            lifelines(first)
            title = f" {index + 1}/{len(phase['steps'])} {step['title']} "
            canvas.put(first, 1, title, "title")
            for row in step["rows"]:
                if "n" in row:                               # a note across lifelines
                    keys, text = row["n"]
                    lo, hi = min(xs[k] for k in keys), max(xs[k] for k in keys)
                    r = canvas.row(number)
                    lifelines(r)
                    text = f" {text} "[: width - 2]
                    centre = max(1, min((lo + hi) // 2 - len(text) // 2, width - 1 - len(text)))
                    canvas.put(r, centre, text, "note")
                    continue
                reply = "r" in row
                sender, receiver, label, sub, log = (list(row["m"] if "m" in row else row["r"]) + ["", ""])[:5]
                a, b = xs[sender], xs[receiver]
                kind = "bad" if "REFUSED" in (log or "") else "rep" if reply else "req"
                top = canvas.row(number)
                lifelines(top)
                line = canvas.row(number)
                lifelines(line)
                if sender == receiver:                       # an action inside one site
                    canvas.put(top, a, "├──┐", kind)
                    canvas.put(line, a, "│◀─┘", kind)
                    canvas.put(top, a + 6, label[: lane_end - a - 6], "label")
                    if sub:
                        canvas.put(line, a + 6, sub[: lane_end - a - 6], "sub")
                else:
                    lo, hi = min(a, b), max(a, b)
                    dash = "╌" if reply else "─"
                    body = dash * (hi - lo - 1)
                    if b > a:
                        canvas.put(line, lo + 1, body[:-1] + "▶", kind)
                    else:
                        canvas.put(line, lo + 1, "◀" + body[1:], kind)
                    start = lo + 2
                    room = max(lane_end - start, 8)
                    canvas.put(top, start, label[:room], "label")
                    if sub and len(label) + 2 < room:
                        canvas.put(top, start + len(label) + 2, sub[: room - len(label) - 2], "sub")
                if log:
                    x = chip_x
                    site = sites[receiver if sender == "CA" else sender]
                    for word in log.split():
                        key = word + (" " + site if word in BY_SITE else "")
                        counted[key] = counted.get(key, 0) + 1
                        chips.append((line, x, word, site if word in BY_SITE else "", counted[key]))
                        x += len(word) + 1
            r = canvas.row(number)
            lifelines(r)
            steps.append((f"{phase['id']}/{index + 1}", f"{phase['title']} · {index + 1}/{len(phase['steps'])} "
                          f"{step['title']}", first, r))
        r = canvas.row(-1)
        lifelines(r)
    return canvas, steps, chips, xs


def lit(chips, log: list[str]) -> set[int]:
    """Indexes of the chips whose log line has appeared (the nth chip needs n such lines)."""
    on = set()
    for i, (_, _, word, site, nth) in enumerate(chips):
        hits = 0
        for line in log:
            words = line.split(" ")
            if len(words) > 2 and words[2] == word and (not site or (words[3] if len(words) > 3 else "").rstrip(":") == site):
                hits += 1
        if hits >= nth:
            on.add(i)
    return on


def run(data: dict, now) -> None:
    curses.wrapper(lambda screen: _main(screen, data, now))


def _main(screen, data: dict, now) -> None:
    curses.curs_set(0)
    curses.use_default_colors()
    pairs = {"blue": curses.COLOR_BLUE, "green": curses.COLOR_GREEN, "red": curses.COLOR_RED,
             "yellow": curses.COLOR_YELLOW, "cyan": curses.COLOR_CYAN}
    for i, colour in enumerate(pairs.values(), 1):
        curses.init_pair(i, colour, -1)
    curses.init_pair(6, curses.COLOR_BLACK, curses.COLOR_YELLOW)       # notes
    curses.init_pair(7, curses.COLOR_BLACK, curses.COLOR_CYAN)         # the current step's title
    colour = {name: curses.color_pair(i) for i, name in enumerate(pairs, 1)}
    style = {"req": colour["blue"] | curses.A_BOLD, "rep": colour["green"] | curses.A_BOLD,
             "bad": colour["red"] | curses.A_BOLD, "life": curses.A_DIM, "frame": curses.A_DIM,
             "title": curses.A_BOLD, "label": curses.A_BOLD, "sub": curses.A_DIM,
             "note": curses.color_pair(6), "": curses.A_NORMAL}
    screen.timeout(500)

    width = height = 0
    current, follow, show_log, top = -1, True, True, 0
    last_id, state = None, {"log": []}
    canvas = steps = chips = xs = None
    polled = 0.0

    def go(index: int) -> None:
        nonlocal current, top
        current = max(-1, min(len(steps) - 1, index))
        if current >= 0:
            top = max(0, steps[current][2] - 2)

    while True:
        h, w = screen.getmaxyx()
        if (w, h) != (width, height):
            width, height = w, h
            canvas, steps, chips, xs = build(data, max(width - 1, 60))
            if current >= 0:
                go(current)
        if time.monotonic() - polled > 0.5:
            polled = time.monotonic()
            try:
                state = now()
            except Exception:
                pass
            step_id = f"{state['stage']}/{state['step']}" if state.get("stage") else ""
            if follow and step_id != last_id:
                last_id = step_id
                match = [i for i, s in enumerate(steps) if s[0] == step_id]
                if match:
                    go(match[0])
                elif not step_id or step_id.startswith("p0"):
                    go(-1)
        on = lit(chips, state.get("log") or [])
        log_rows = LOG_ROWS if show_log and state.get("log") else 0
        body_rows = max(height - HEAD_ROWS - log_rows - 1, 3)
        top = max(0, min(top, len(canvas.rows) - body_rows))

        screen.erase()
        where = "every step" if current < 0 else steps[current][1]
        head = f" sd {data['title']}   {where}"
        keys = f"{'following' if follow else 'by hand'} · ↑↓ step · a all · f follow · l log · q quit "
        put(screen, 0, 0, head[: width - 1], curses.A_BOLD)
        if len(head) + len(keys) < width:
            put(screen, 0, width - len(keys) - 1, keys, curses.A_DIM)
        for key in ORDER:
            life = data["lifelines"][key]
            for r, text, attr in ((1, f" {life['name']} ", curses.A_BOLD | curses.A_REVERSE),
                                  (2, life["type"][:26], curses.A_DIM)):
                x = max(0, min(xs[key] - len(text) // 2, width - 1 - len(text)))
                put(screen, r, x, text, attr)
        put(screen, 3, 0, "─" * (width - 1), curses.A_DIM)

        chip_at = {(c[0], c[1]): i for i, c in enumerate(chips)}
        for screen_row in range(body_rows):
            r = top + screen_row
            if r >= len(canvas.rows):
                break
            step = canvas.step_of[r]
            future = current >= 0 and step > current
            here = current >= 0 and step == current
            y = HEAD_ROWS + screen_row
            for x, (ch, kind) in enumerate(canvas.rows[r][: width - 1]):
                if ch == " ":
                    continue
                attr = style[kind]
                if kind == "title" and here:
                    attr = curses.color_pair(7) | curses.A_BOLD
                if future:
                    attr = curses.A_DIM
                put(screen, y, x, ch, attr)
            if here:
                put(screen, y, 0, "▌", colour["cyan"] | curses.A_BOLD)
            for (cr, cx), i in chip_at.items():
                if cr == r and cx < width - 1:
                    word = chips[i][2]
                    attr = (colour[CHIP.get(word, "cyan")] | curses.A_BOLD) if i in on else curses.A_DIM
                    put(screen, y, cx, word[: width - 1 - cx], attr)

        if log_rows:
            y0 = height - log_rows - 1
            put(screen, y0, 0, ("─ live: the authority's log (CA-Log pane) " + "─" * width)[: width - 1], curses.A_DIM)
            for i, line in enumerate((state.get("log") or [])[-(log_rows - 1):]):
                words = line.split(" ")
                put(screen, y0 + 1 + i, 1, " ".join(words[:2]) + " ", curses.A_DIM)
                x = len(" ".join(words[:2])) + 2
                word = words[2] if len(words) > 2 else ""
                put(screen, y0 + 1 + i, x, word, colour[CHIP.get(word, "cyan")] | curses.A_BOLD)
                put(screen, y0 + 1 + i, x + len(word), (" " + " ".join(words[3:]))[: max(width - x - len(word) - 1, 0)])
        screen.refresh()

        key = screen.getch()
        if key in (ord("q"), 27):
            return
        if key in (curses.KEY_DOWN, ord("j"), curses.KEY_RIGHT, ord(" ")):
            follow = False
            go(current + 1)
        elif key in (curses.KEY_UP, ord("k"), curses.KEY_LEFT):
            follow = False
            go(current - 1)
        elif key == curses.KEY_NPAGE:
            top += body_rows - 2
        elif key == curses.KEY_PPAGE:
            top = max(0, top - body_rows + 2)
        elif key == ord("a"):
            follow = False
            go(-1)
            top = 0
        elif key == ord("f"):
            follow, last_id = not follow, None
        elif key == ord("l"):
            show_log = not show_log


def put(screen, y: int, x: int, text: str, attr: int = 0) -> None:
    """addstr that ignores what does not fit (curses raises at the bottom-right corner)."""
    try:
        screen.addstr(y, x, text, attr)
    except curses.error:
        pass
