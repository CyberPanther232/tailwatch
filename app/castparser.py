"""Reconstruct the commands typed in an SSH session from a tsrecorder .cast file.

tsrecorder writes asciinema v2 files: a JSON header line followed by
``[elapsed_seconds, "o", "<terminal output>"]`` lines. Only terminal *output* is
recorded, never keystrokes, so commands are recovered from what the shell echoed
back. Three methods are used, recorded on every command as ``method``:

``exec``
    ``ssh host 'cmd'`` sessions: the command is in the header. Exact.

``bracketed-paste``
    bash >= 5.1, zsh and most modern line editors switch bracketed paste mode on
    (``ESC[?2004h``) when they start reading a line and off (``ESC[?2004l``) when
    the line is submitted. The output is replayed through a terminal emulator and
    the text between the end of the prompt and the cursor is read off the screen
    at submit time, so backspaces, history recall and tab completion come out as
    the final command line. Reliable.

``prompt-regex``
    Fallback for shells without bracketed paste (sh, dash, old bash): any output
    line that looks like ``user@host:path$ something``. Best effort; program
    output that resembles a prompt will be misread as a command.
"""

import json
import re
from dataclasses import dataclass
from typing import List, Optional, Tuple

import pyte

MARKER_RE = re.compile(r"(\x1b\[\?(?:2004|1049|1047|47)[hl])")
PARTIAL_ESC_RE = re.compile(r"\x1b(?:\[(?:\?\d*)?)?$")
ANSI_RE = re.compile(
    r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[()][0-9A-Za-z]|[@-Z\\-_=>])"
)
PROMPT_RE = re.compile(
    r"^(?:\([^)]{1,40}\)\s?)?"
    r"(?:\[?[\w.-]+@[\w.-]+[^$#%>\n]{0,200}[$#%>]|[$#])\s+(?P<cmd>\S.*)$"
)


@dataclass
class ParsedCommand:
    seq: int
    offset: float  # seconds since session start
    command: str
    method: str


class _Screen(pyte.Screen):
    """pyte screen that counts how many lines have scrolled off the top."""

    scrolled = 0

    def index(self):
        bottom = self.margins.bottom if self.margins else self.lines - 1
        if self.cursor.y == bottom:
            self.scrolled += 1
        super().index()


class CastParser:
    """Incremental parser: feed it the file one line at a time."""

    def __init__(self) -> None:
        self.header: Optional[dict] = None
        self.last_offset = 0.0
        self._seq = 0
        self._screen: Optional[_Screen] = None
        self._stream: Optional[pyte.Stream] = None
        self._carry = ""
        self._alt_screen = False
        self._bp_seen = False
        self._editing = False
        self._await_start = False
        # (row, col, scrolled-at-capture, prompt text left of the cursor)
        self._start: Optional[Tuple[int, int, int, str]] = None
        self._line: List[str] = []
        self._cr = False

    # -- input ---------------------------------------------------------------

    def feed_line(self, raw: str) -> List[ParsedCommand]:
        raw = raw.strip()
        if not raw:
            return []
        try:
            obj = json.loads(raw)
        except ValueError:
            return []

        if self.header is None:
            if not isinstance(obj, dict):
                return []
            self.header = obj
            cols, rows = obj.get("width") or 0, obj.get("height") or 0
            self._screen = _Screen(cols if 0 < cols <= 1000 else 80, rows if 0 < rows <= 500 else 24)
            self._stream = pyte.Stream(self._screen)
            command = (obj.get("command") or "").strip()
            return [self._emit(0.0, command, "exec")] if command else []

        if not isinstance(obj, list) or len(obj) < 3 or not isinstance(obj[2], str):
            return []
        try:
            t = float(obj[0])
        except (TypeError, ValueError):
            return []
        self.last_offset = max(self.last_offset, t)
        kind, data = obj[1], obj[2]
        if kind == "r":
            m = re.fullmatch(r"(\d+)x(\d+)", data)
            if m and 0 < int(m.group(1)) <= 1000 and 0 < int(m.group(2)) <= 500:
                self._screen.resize(lines=int(m.group(2)), columns=int(m.group(1)))
            return []
        if kind != "o":
            return []
        return self._feed_output(t, data)

    def _feed_output(self, t: float, data: str) -> List[ParsedCommand]:
        data = self._carry + data
        self._carry = ""
        m = PARTIAL_ESC_RE.search(data)
        if m:  # escape sequence split across two events
            self._carry, data = data[m.start():], data[: m.start()]

        out: List[ParsedCommand] = []
        for piece in MARKER_RE.split(data):
            if not piece:
                continue
            if MARKER_RE.fullmatch(piece):
                self._on_marker(piece, t, out)
                continue
            try:
                self._stream.feed(piece)
            except Exception:  # never let odd terminal data stop ingestion
                pass
            if not self._bp_seen:
                self._fallback_feed(piece, t, out)

        # The prompt is complete once the event carrying ESC[?2004h has been
        # drawn (bash prints the prompt after the marker, zsh before it).
        if self._await_start:
            self._capture_start()
        return out

    # -- bracketed paste method ------------------------------------------------

    def _on_marker(self, marker: str, t: float, out: List[ParsedCommand]) -> None:
        on = marker.endswith("h")
        if "2004" not in marker:  # alternate screen: vim, less, htop, ...
            self._alt_screen = on
            if on:
                self._editing = self._await_start = False
            return
        if self._alt_screen:
            return
        if on:
            self._bp_seen = True
            self._editing = self._await_start = True
            self._start = None
            return
        if not self._editing:
            return
        if self._await_start:
            self._capture_start()
        text = self._read_command()
        self._editing = False
        if text:
            out.append(self._emit(t, text, "bracketed-paste"))

    def _capture_start(self) -> None:
        s = self._screen
        row, col = s.cursor.y, s.cursor.x
        self._start = (row, col, s.scrolled, s.display[row][:col])
        self._await_start = False

    def _read_command(self) -> str:
        s = self._screen
        row, col, scrolled0, prompt = self._start
        display = s.display
        cur = min(s.cursor.y, s.lines - 1)

        # Find the prompt nearest above the cursor. It moves when the screen is
        # cleared or when tab completion lists candidates and redraws the line.
        found = None
        if prompt.strip():
            for r in range(cur, -1, -1):
                if display[r].startswith(prompt):
                    found = r
                    break
        if found is not None:
            start_row, start_col = found, len(prompt)
        else:
            start_row, start_col = row - (s.scrolled - scrolled0), col
            if start_row < 0:  # start of a very long command scrolled away
                start_row, start_col = 0, 0
            elif start_row > cur:
                start_row, start_col = cur, 0

        parts = []
        for r in range(start_row, cur + 1):
            line = display[r]
            seg = line[start_col:] if r == start_row else line
            wrapped = not line.endswith(" ")  # line filled to the last column
            parts.append(seg if wrapped else seg.rstrip() + "\n")
        return "".join(parts).strip()

    # -- prompt regex fallback -------------------------------------------------

    def _fallback_feed(self, piece: str, t: float, out: List[ParsedCommand]) -> None:
        for ch in ANSI_RE.sub("", piece):
            if ch == "\n":
                self._cr = False
                line = "".join(self._line)
                self._line = []
                m = PROMPT_RE.match(line)
                if m:
                    out.append(self._emit(t, m.group("cmd").strip(), "prompt-regex"))
                continue
            if self._cr:  # bare carriage return: the line is being redrawn
                self._line = []
                self._cr = False
            if ch == "\r":
                self._cr = True
            elif ch == "\b":
                if self._line:
                    self._line.pop()
            elif ch >= " " or ch == "\t":
                self._line.append(ch)

    def _emit(self, t: float, command: str, method: str) -> ParsedCommand:
        cmd = ParsedCommand(self._seq, t, command, method)
        self._seq += 1
        return cmd


def parse_cast(lines) -> Tuple[Optional[dict], List[ParsedCommand]]:
    """Parse a whole recording. Returns (header, commands)."""
    parser = CastParser()
    commands: List[ParsedCommand] = []
    for line in lines:
        commands.extend(parser.feed_line(line))
    return parser.header, commands
