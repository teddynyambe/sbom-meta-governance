"""The sequence diagram of the short track, drawn in the terminal (demo/director diagram --tui).

The same data as the browser page (demo/sequence.json). The diagram starts empty and grows
with the run: a step's heading appears when the director reaches it, and its arrows are drawn
when its command runs, each one travelling from the sender's lifeline to the receiver's. An
arrow that the authority logs (CSR, ISSUED, ...) waits for its line in the CA-Log pane, so it
moves when the message is really received.

Keys: down/up or j/k = next/previous step by hand, PgUp/PgDn = scroll, a = every step,
f = follow the director again, l = the log at the bottom, q = quit.
"""
from __future__ import annotations

import curses
import time

CHIP = {"CREATED": "green", "STARTED": "green", "ISSUED": "green", "JOINED": "green",
        "REFUSED": "red", "REVOKED": "red", "TOKEN": "yellow", "CSR": "yellow",
        "CONNECTED": "cyan", "DIRECTORY": "cyan", "ROOT": "cyan"}
BY_SITE = ("CSR", "ISSUED", "REFUSED", "JOINED")      # log words whose line names the site
CHIP_COLS = 18                                        # room right of the authority's lifeline
HEAD_ROWS = 4                                         # title line + lifeline heads
LOG_ROWS = 7
TRAVEL = {"msg": 0.7, "self": 0.35, "note": 0.25}     # seconds an element takes to appear
GAP = 0.25                                            # seconds between two elements
FRAME, TITLE, SPACER = -1, 0, 10 ** 6                 # element numbers of the rows that are not messages


class Canvas:
    """Rows of cells, each cell a (character, style) pair; built once per terminal width.
    `group` says what each row belongs to: (step, element), element 1.. being its messages."""

    def __init__(self, width: int):
        self.width = width
        self.rows: list[list[tuple[str, str]]] = []
        self.group: list[tuple[int, int]] = []

    def row(self, step: int, element: int) -> int:
        self.rows.append([(" ", "")] * self.width)
        self.group.append((step, element))
        return len(self.rows) - 1

    def put(self, r: int, x: int, text: str, style: str = "") -> None:
        cells = self.rows[r]
        for i, ch in enumerate(text):
            if 0 <= x + i < self.width:
                cells[x + i] = (ch, style)


def lanes(data: dict) -> list[str]:
    """The lifelines that have a lane of their own, left to right; the last is the authority."""
    return [key for key, life in data["lifelines"].items() if not life.get("temporary")]


def positions(order: list[str], width: int) -> dict[str, int]:
    left, right = 14, width - CHIP_COLS - 2
    span = (right - left) / max(len(order) - 1, 1)
    return {key: int(left + i * span) for i, key in enumerate(order)}


def build(data: dict, width: int):
    """Lay the diagram out for this width. Returns the canvas, the steps [(id, label)], each
    step's elements [{kind, line, lo, hi, right, chips}], the log chips
    [(row, x, word, site, nth)] and the lifeline positions."""
    order = lanes(data)
    xs = positions(order, width)
    guests = [key for key, life in data["lifelines"].items() if life.get("temporary")]
    for key in guests:                # a temporary lifeline has the last lane until its last message
        xs[key] = xs[order[-1]]
    flat = [step for phase in data["phases"] for step in phase["steps"]]
    uses = lambda step, key: any(key in (row.get("m") or row.get("r") or [])[:2] for row in step["rows"])
    github_last = max([i for i, step in enumerate(flat) if any(uses(step, key) for key in guests)], default=-1)
    authority_first = min([i for i, step in enumerate(flat) if uses(step, order[-1])], default=0) if guests else 0
    sites = {key: life["site"] for key, life in data["lifelines"].items()}
    canvas, steps, elements, chips, counted = Canvas(width), [], [], [], {}
    chip_x = xs["CA"] + 2
    edge = width - 1                  # a label row has no log words, so a label may run to the edge

    def lifelines(r: int) -> None:
        step = canvas.group[r][0]
        for key in order[:-1]:
            canvas.put(r, xs[key], "│", "life")
        if step <= github_last or step >= authority_first:      # between the two the lane is empty
            canvas.put(r, xs[order[-1]], "│", "life")

    for phase in data["phases"]:
        r = canvas.row(len(steps), FRAME)
        canvas.put(r, 0, "┌─ " + phase["title"] + " " + "─" * width, "frame")
        for index, step in enumerate(phase["steps"]):
            number = len(steps)
            r = canvas.row(number, TITLE)
            lifelines(r)
            canvas.put(r, 1, f" {index + 1}/{len(phase['steps'])} {step['title']} ", "title")
            mine = []
            for element, row in enumerate([r for r in step["rows"] if "n" not in r], 1):
                if "n" in row:        # a note, not a message: the browser page shows it, this view does not
                    continue
                reply = "r" in row
                sender, receiver, label, sub, log = (list(row["m"] if "m" in row else row["r"]) + ["", ""])[:5]
                a, b = xs[sender], xs[receiver]
                kind = "bad" if "REFUSED" in (log or "") else "rep" if reply else "req"
                top = canvas.row(number, element)
                lifelines(top)
                line = canvas.row(number, element)
                lifelines(line)
                lo, hi = min(a, b), max(a, b)
                if sender == receiver:                       # an action inside one site
                    canvas.put(top, a, "├──┐", kind)
                    canvas.put(line, a, "│◀─┘", kind)
                    canvas.put(top, a + 6, label[: edge - a - 6], "label")
                    if sub:
                        canvas.put(line, a + 6, sub[: chip_x - 1 - a - 6], "sub")
                else:
                    body = ("╌" if reply else "─") * (hi - lo - 1)
                    canvas.put(line, lo + 1, body[:-1] + "▶" if b > a else "◀" + body[1:], kind)
                    start, room = lo + 2, max(edge - lo - 2, 8)
                    canvas.put(top, start, label[:room], "label")
                    if sub and len(label) + 2 < room:
                        canvas.put(top, start + len(label) + 2, sub[: room - len(label) - 2], "sub")
                made = {"kind": "self" if sender == receiver else "msg", "line": line, "lo": lo, "hi": hi,
                        "right": b > a, "dash": "╌" if reply else "─", "chips": []}
                if log:
                    x = chip_x
                    site = sites[receiver if sender == "CA" else sender]
                    for word in log.split():
                        key = word + (" " + site if word in BY_SITE else "")
                        counted[key] = counted.get(key, 0) + 1
                        made["chips"].append(len(chips))
                        chips.append((line, x, word, site if word in BY_SITE else "", counted[key]))
                        x += len(word) + 1
                mine.append(made)
            r = canvas.row(number, SPACER)
            lifelines(r)
            if number == github_last:                           # the end of GitHub's lifeline
                canvas.put(r, xs[order[-1]], "╳", "life")
            elements.append(mine)
            steps.append((f"{phase['id']}/{index + 1}",
                          f"{phase['title']} · {index + 1}/{len(phase['steps'])} {step['title']}"))
        lifelines(canvas.row(len(steps) - 1, SPACER))
    xs["github_last"], xs["authority_first"], xs["guest"] = github_last, authority_first, (guests or [""])[0]
    return canvas, steps, elements, chips, xs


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


def run(data: dict, now, show_log: bool = True) -> None:
    curses.wrapper(lambda screen: _main(screen, data, now, show_log))


def _main(screen, data: dict, now, show_log: bool = True) -> None:
    curses.curs_set(0)
    curses.use_default_colors()
    pairs = {"blue": curses.COLOR_BLUE, "green": curses.COLOR_GREEN, "red": curses.COLOR_RED,
             "yellow": curses.COLOR_YELLOW, "cyan": curses.COLOR_CYAN}
    for i, shade in enumerate(pairs.values(), 1):
        curses.init_pair(i, shade, -1)
    curses.init_pair(6, curses.COLOR_BLACK, curses.COLOR_YELLOW)       # notes
    curses.init_pair(7, curses.COLOR_BLACK, curses.COLOR_CYAN)         # the current step's title
    colour = {name: curses.color_pair(i) for i, name in enumerate(pairs, 1)}
    style = {"req": colour["blue"] | curses.A_BOLD, "rep": colour["green"] | curses.A_BOLD,
             "bad": colour["red"] | curses.A_BOLD, "life": curses.A_DIM, "frame": curses.A_DIM,
             "title": curses.A_BOLD, "label": curses.A_BOLD, "sub": curses.A_DIM,
             "note": curses.color_pair(6), "": curses.A_NORMAL}

    width = height = 0
    canvas = steps = elements = chips = xs = None
    # What is drawn: every step before `current`, and the first `shown` elements of `current`.
    # `began` is when the next element started to appear (None: it has not started).
    current, shown, began, ready_at = -1, 0, None, 0.0
    everything, follow = False, True
    top, pinned = 0, True
    state, seen, polled = {"log": []}, None, 0.0

    while True:
        h, w = screen.getmaxyx()
        if (w, h) != (width, height):
            width, height = w, h
            canvas, steps, elements, chips, xs = build(data, max(width - 1, 60))
        clock = time.monotonic()

        # Where the director is.
        if clock - polled > 0.3:
            polled = clock
            try:
                state = now()
            except Exception:
                pass
        ids = [s[0] for s in steps]
        at = f"{state['stage']}/{state['step']}" if state.get("stage") else ""
        director = ids.index(at) if at in ids else -1
        phase_state = state.get("state", "running")
        if follow and (at, director) != seen:
            seen = (at, director)
            if director != current:
                current, shown, began, everything, pinned = director, 0, None, False, True
        on = lit(chips, state.get("log") or [])

        # Let the next element of the current step appear.
        if not everything and 0 <= current < len(steps) and shown < len(elements[current]):
            element = elements[current][shown]
            mine = follow and director == current
            if began is None:
                waiting_for_enter = mine and phase_state == "waiting"
                waiting_for_log = mine and phase_state == "running" and any(c not in on for c in element["chips"])
                if not waiting_for_enter and not waiting_for_log and clock >= ready_at:
                    began, pinned = clock, True
            elif clock - began >= TRAVEL[element["kind"]]:
                shown, began, ready_at = shown + 1, None, clock + GAP

        def visible(step: int, element: int) -> bool:
            if everything or step < current:
                return True
            if step > current:
                return False
            return element in (FRAME, TITLE) or element <= shown or (element == shown + 1 and began is not None)

        log_rows = LOG_ROWS if show_log and state.get("log") else 0
        body_rows = max(height - HEAD_ROWS - log_rows - 1, 3)
        drawn = [r for r in range(len(canvas.rows)) if visible(*canvas.group[r])]
        if pinned and drawn:
            top = drawn[-1] - body_rows + 3
        top = max(0, min(top, len(canvas.rows) - body_rows))

        screen.erase()
        if everything:
            where = "every step"
        elif current < 0:
            where = "waiting for the director (demo/director run short)"
        else:
            where = steps[current][1]
            if follow and director == current and phase_state == "waiting":
                where += "   [next: press Enter in the director]"
        head = f" sd {data['title']}   {where}"
        keys = f"{'following' if follow else 'by hand'} · ↓↑ step · a all · f follow · l log · q quit "
        put(screen, 0, 0, head[: width - 1], curses.A_BOLD)
        if len(head) + len(keys) < width:
            put(screen, 0, width - len(keys) - 1, keys, curses.A_DIM)
        github = not everything and xs["github_last"] >= 0 and current <= xs["github_last"]   # whose lane the last one is now
        empty = not everything and not github and current < xs["authority_first"]   # no authority yet
        for key in lanes(data)[:-1] + ([xs["guest"]] if github else [] if empty else lanes(data)[-1:]):
            life = data["lifelines"][key]
            for r, text, attr in ((1, f" {life['name']} ", curses.A_BOLD | curses.A_REVERSE),
                                  (2, life["type"][:30], curses.A_DIM)):
                put(screen, r, max(0, min(xs[key] - len(text) // 2, width - 1 - len(text))), text, attr)
        put(screen, 3, 0, "─" * (width - 1), curses.A_DIM)

        moving = elements[current][shown] if began is not None and not everything else None
        chip_rows: dict[int, list[int]] = {}
        for i, chip in enumerate(chips):
            chip_rows.setdefault(chip[0], []).append(i)
        for screen_row in range(body_rows):
            r = top + screen_row
            if r >= len(canvas.rows):
                break
            step, element = canvas.group[r]
            if not visible(step, element):
                continue
            here = not everything and step == current
            y = HEAD_ROWS + screen_row
            cells = list(enumerate(canvas.rows[r][: width - 1]))
            travelling = moving is not None and moving["kind"] == "msg" and moving["line"] == r
            if travelling:                                    # the arrow has only got part of the way
                lo, hi = moving["lo"], moving["hi"]
                done = int(min(1.0, (clock - began) / TRAVEL["msg"]) * (hi - lo - 1))
                reach = range(lo + 1, lo + 1 + done) if moving["right"] else range(hi - done, hi)
                tip = (lo + done) if moving["right"] else (hi - done)
                kept = []
                for x, (ch, kind) in cells:
                    if lo < x < hi and kind in ("req", "rep", "bad"):
                        if x not in reach:
                            continue
                        if x == tip:
                            ch = "▶" if moving["right"] else "◀"
                        elif ch in "▶◀":
                            ch = moving["dash"]
                    kept.append((x, (ch, kind)))
                cells = kept
            for x, (ch, kind) in cells:
                if ch == " ":
                    continue
                attr = style[kind]
                if kind == "title" and here:
                    attr = curses.color_pair(7) | curses.A_BOLD
                put(screen, y, x, ch, attr)
            if here:
                put(screen, y, 0, "▌", colour["cyan"] | curses.A_BOLD)
            if not travelling and not (moving is not None and moving["line"] == r):
                for i in chip_rows.get(r, []):                # the log word, once the message has arrived
                    _, cx, word, _, _ = chips[i]
                    if cx < width - 1:
                        heard = i in on or not follow
                        put(screen, y, cx, word[: width - 1 - cx],
                            (colour[CHIP.get(word, "cyan")] | curses.A_BOLD) if heard else curses.A_DIM)

        if log_rows:
            y0 = height - log_rows - 1
            put(screen, y0, 0, ("─ live: the authority's log (CA-Log pane) " + "─" * width)[: width - 1], curses.A_DIM)
            for i, line in enumerate((state.get("log") or [])[-(log_rows - 1):]):
                words = line.split(" ")
                stamp = " ".join(words[:2]) + " "
                word = words[2] if len(words) > 2 else ""
                put(screen, y0 + 1 + i, 1, stamp, curses.A_DIM)
                put(screen, y0 + 1 + i, 1 + len(stamp), word, colour[CHIP.get(word, "cyan")] | curses.A_BOLD)
                rest = " " + " ".join(words[3:])
                put(screen, y0 + 1 + i, 1 + len(stamp) + len(word), rest[: max(width - 2 - len(stamp) - len(word), 0)])
        screen.refresh()

        screen.timeout(40 if began is not None else 150)
        key = screen.getch()
        if key in (ord("q"), 27):
            return
        if key in (curses.KEY_DOWN, ord("j"), curses.KEY_RIGHT, ord(" ")):
            follow, everything, pinned = False, False, True
            if 0 <= current < len(steps) and shown < len(elements[current]):
                shown, began = len(elements[current]), None          # finish this step first
            elif current < len(steps) - 1:
                current, shown, began = current + 1, 0, None
        elif key in (curses.KEY_UP, ord("k"), curses.KEY_LEFT):
            follow, everything, pinned = False, False, True
            current = max(current - 1, -1)
            shown, began = (len(elements[current]) if current >= 0 else 0), None
        elif key == curses.KEY_NPAGE:
            top, pinned = top + body_rows - 2, False
        elif key == curses.KEY_PPAGE:
            top, pinned = max(0, top - body_rows + 2), False
        elif key == ord("a"):
            follow, everything, top, pinned = False, not everything, 0, False
        elif key == ord("f"):
            follow, everything, seen, pinned = True, False, None, True
        elif key == ord("l"):
            show_log = not show_log


def put(screen, y: int, x: int, text: str, attr: int = 0) -> None:
    """addstr that ignores what does not fit (curses raises at the bottom-right corner)."""
    try:
        screen.addstr(y, x, text, attr)
    except curses.error:
        pass
