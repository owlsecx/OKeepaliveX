from __future__ import annotations

from .presence import path_is_file
import glob
import os
import re
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from .config import CONFIG
from .ctx_helpers import Ctx, in_temp_dir, writable_parent

_TOKEN_RE = re.compile(r'"(?:[^"\\]|\\.)*"|\{|\}|[^\s{}"]+')

class Node:
    __slots__ = ("name", "args", "children", "file", "line", "block")

    def __init__(self, name: str, args: List[str], file: str, line: int, block: bool = False) -> None:
        self.name = name
        self.args = args
        self.children: List["Node"] = []
        self.file = file
        self.line = line
        self.block = block

    def all(self, name: str) -> List["Node"]:
        return [c for c in self.children if c.name == name]

    def get(self, name: str) -> Optional["Node"]:
        for c in self.children:
            if c.name == name:
                return c
        return None

    def has(self, name: str) -> bool:
        return self.get(name) is not None

    def val(self, name: str, default: Optional[str] = None) -> Optional[str]:
        n = self.get(name)
        if n is None:
            return default
        return n.args[0] if n.args else ""

    def label(self) -> str:
        return self.args[0] if self.args else "?"

    def walk(self) -> List["Node"]:
        out: List[Node] = []
        for c in self.children:
            out.append(c)
            out.extend(c.walk())
        return out

    def __repr__(self) -> str:  # pragma: no cover - debug helper
        return "Node(" + self.name + " " + " ".join(self.args) + ")"

def unquote(t: str) -> str:
    if len(t) >= 2 and t[0] == '"' and t[-1] == '"':
        return t[1:-1].replace('\\"', '"')
    return t

def tokenize_line(line: str) -> List[str]:
    out: List[str] = []
    for m in _TOKEN_RE.finditer(line):
        t = m.group(0)
        if t[0] in "#!" and t[0] != '"':
            break
        out.append(t)
    return out

class Doc:
    """One keepalived configuration (main file + includes) parsed into a Node tree."""

    def __init__(self, main: Path, ctx: Ctx) -> None:
        self.main = main
        self.ctx = ctx
        self.display = ctx.display(main)
        self.root = Node("<root>", [], self.display, 0, True)
        self.files: List[Path] = []
        self.texts: Dict[str, str] = {}
        self.read_errors: List[Tuple[str, str]] = []
        self.include_issues: List[Tuple[str, str, str, int]] = []  # (rule, evidence, file, line)
        self.brace_errors: List[Tuple[str, int, str]] = []
        self._seen: Set[str] = set()

    # ── loading ───────────────────────────────────────────────
    def _lines(self, path: Path, depth: int) -> List[Tuple[List[str], str, int]]:
        disp = self.ctx.display(path)
        key = os.path.abspath(path)
        if key in self._seen:
            self.include_issues.append(("OKA-126", "include loop: " + disp, disp, 0))
            return []
        if len(self.files) >= int(CONFIG.get("max_files", 200)):
            self.include_issues.append(("OKA-126", "max_files limit reached at " + disp, disp, 0))
            return []
        self._seen.add(key)
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            self.read_errors.append((disp, str(e)))
            return []
        self.files.append(path)
        self.texts[disp] = text
        out: List[Tuple[List[str], str, int]] = []
        for no, raw in enumerate(text.splitlines(), 1):
            toks = tokenize_line(raw)
            if not toks:
                continue
            if toks[0] in ("include", "@include", "$include") and len(toks) >= 2:
                out.extend(self._include(unquote(toks[1]), path, disp, no, depth))
                continue
            out.append((toks, disp, no))
        return out

    def _include(self, pattern: str, parent: Path, disp: str, no: int, depth: int
                 ) -> List[Tuple[List[str], str, int]]:
        if depth >= int(CONFIG.get("max_include_depth", 8)):
            self.include_issues.append(("OKA-126", "depth limit at include " + pattern, disp, no))
            return []
        if in_temp_dir(pattern):
            self.include_issues.append(("OKA-115", "include " + pattern, disp, no))
        real_pat = self.ctx.real(pattern, parent.parent)
        matches = sorted(Path(m) for m in glob.glob(str(real_pat)))
        matches = [m for m in matches if path_is_file(m)]
        if not matches:
            self.include_issues.append(("OKA-114", "include " + pattern, disp, no))
            return []
        out: List[Tuple[List[str], str, int]] = []
        for m in matches:
            wp = writable_parent(m, self.ctx) if CONFIG.get("check_perms", True) else None
            if wp and not in_temp_dir(pattern):
                self.include_issues.append(("OKA-115", "include dir writable: " + wp, disp, no))
            out.extend(self._lines(m, depth + 1))
        return out

    def load(self) -> "Doc":
        lines = self._lines(self.main, 0)
        self._build(lines)
        return self

    # ── tree construction ─────────────────────────────────────
    def _build(self, lines: List[Tuple[List[str], str, int]]) -> None:
        stack: List[Node] = [self.root]
        for toks, disp, no in lines:
            buf: List[str] = []

            def flush() -> None:
                if buf:
                    words = [unquote(t) for t in buf]
                    stack[-1].children.append(Node(words[0], words[1:], disp, no))
                    buf.clear()

            for t in toks:
                if t == "{":
                    if buf:
                        words = [unquote(x) for x in buf]
                        n = Node(words[0], words[1:], disp, no, True)
                        buf.clear()
                    elif stack[-1].children and not stack[-1].children[-1].block:
                        n = stack[-1].children.pop()
                        n.block = True
                    else:
                        n = Node("{", [], disp, no, True)
                    stack[-1].children.append(n)
                    stack.append(n)
                elif t == "}":
                    flush()
                    if len(stack) > 1:
                        stack.pop()
                    else:
                        self.brace_errors.append((disp, no, "unexpected '}'"))
                else:
                    buf.append(t)
            flush()
        while len(stack) > 1:
            n = stack.pop()
            self.brace_errors.append((n.file, n.line, "unclosed block " + n.name + " " + " ".join(n.args)))

    # ── accessors ─────────────────────────────────────────────
    def blocks(self, name: str) -> List[Node]:
        return self.root.all(name)

    def global_defs(self) -> Node:
        gds = self.blocks("global_defs")
        if not gds:
            return Node("global_defs", [], self.display, 0, True)
        if len(gds) == 1:
            return gds[0]
        merged = Node("global_defs", [], gds[0].file, gds[0].line, True)
        for g in gds:
            merged.children.extend(g.children)
        return merged

    def instances(self) -> List[Node]:
        return self.blocks("vrrp_instance")

    def scripts(self) -> Dict[str, Node]:
        return {n.label(): n for n in self.blocks("vrrp_script")}

    def virtual_servers(self) -> List[Node]:
        return self.blocks("virtual_server")

    def vrrp_version(self) -> int:
        v = self.global_defs().val("vrrp_version")
        try:
            return int(v) if v else 2
        except ValueError:
            return 2

    def has_secret(self) -> bool:
        return any(n.name == "auth_pass" and n.args for n in self.root.walk())

def list_values(block: Optional[Node]) -> List[Tuple[str, Node]]:
    """Entries of a list-style block (virtual_ipaddress, unicast_peer, track_script, …)."""
    if block is None:
        return []
    out = [(c.name, c) for c in block.children]
    if not block.block and block.args:
        out.extend((a, block) for a in block.args)
    return out
