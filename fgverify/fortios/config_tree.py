"""Generic parser for FortiOS CLI configuration text (``show full-configuration`` or a backup).

The FortiOS configuration language is a tree of ``config <path>`` blocks.  A block
either holds ``set`` statements directly, or a list of ``edit <name>`` entries,
each of which holds ``set`` statements and nested ``config`` blocks.  Order of
``edit`` entries is preserved, because firewall policies are evaluated in list
order.

This module knows nothing about firewall semantics; see :mod:`.objects`.
"""
from __future__ import annotations

import shlex
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple


@dataclass
class Block:
    settings: Dict[str, List[str]] = field(default_factory=dict)
    configs: Dict[str, "Block"] = field(default_factory=dict)
    edits: List[Tuple[str, "Block"]] = field(default_factory=list)

    def get(self, key: str, default: Optional[List[str]] = None) -> Optional[List[str]]:
        return self.settings.get(key, default)

    def first(self, key: str, default: Optional[str] = None) -> Optional[str]:
        v = self.settings.get(key)
        return v[0] if v else default

    def edit_map(self) -> Dict[str, "Block"]:
        return {name: blk for name, blk in self.edits}


class ConfigSyntaxError(ValueError):
    pass


def _tokens(line: str) -> List[str]:
    lex = shlex.shlex(line, posix=True)
    lex.whitespace_split = True
    lex.commenters = ""
    lex.escape = "\\"
    try:
        return list(lex)
    except ValueError as exc:  # unbalanced quotes
        raise ConfigSyntaxError(f"cannot tokenise line: {line!r}: {exc}") from exc


def _open_quote(s: str, inside: bool) -> bool:
    """Return whether a double-quoted string is still open after scanning s."""
    esc = False
    for ch in s:
        if esc:
            esc = False
        elif ch == "\\":
            esc = True
        elif ch == '"':
            inside = not inside
    return inside


def _statements(text: str) -> List[str]:
    """Split the text into statements.  A quoted value may span several lines (replacement
    messages in a full configuration hold whole HTML pages), so physical lines are joined
    while a double quote is open; comment and blank lines count only outside a value."""
    out: List[str] = []
    buf: List[str] = []
    inside = False
    for raw in text.splitlines():
        if not inside:
            s = raw.strip()
            if not s or s.startswith("#"):
                continue
            buf = [s]
            inside = _open_quote(s, False)
        else:
            buf.append(raw)
            inside = _open_quote(raw, True)
        if not inside:
            out.append("\n".join(buf))
            buf = []
    if inside:
        raise ConfigSyntaxError("unterminated quoted value at end of input")
    return out


def parse(text: str) -> Block:
    """Parse configuration text into a :class:`Block` tree."""
    lines = _statements(text)
    root = Block()
    stack: List[Tuple[str, Block]] = [("root", root)]  # (kind, block): kind in root/config/edit
    for lineno, s in enumerate(lines, 1):
        toks = _tokens(s)
        if not toks:
            continue
        kw = toks[0]
        cur_kind, cur = stack[-1]
        if kw == "config":
            path = " ".join(toks[1:])
            blk = Block()
            # repeated blocks with the same path at the same level are merged in order
            if path in cur.configs:
                blk = cur.configs[path]
            else:
                cur.configs[path] = blk
            stack.append(("config", blk))
        elif kw == "edit":
            if cur_kind != "config":
                raise ConfigSyntaxError(f"'edit' outside a config block near: {s}")
            name = toks[1] if len(toks) > 1 else ""
            eb = Block()
            cur.edits.append((name, eb))
            stack.append(("edit", eb))
        elif kw == "next":
            if cur_kind != "edit":
                raise ConfigSyntaxError(f"'next' without 'edit' near: {s}")
            stack.pop()
        elif kw == "end":
            if cur_kind == "edit":  # tolerate a missing 'next'
                stack.pop()
                cur_kind, cur = stack[-1]
            if cur_kind != "config":
                raise ConfigSyntaxError(f"'end' without 'config' near: {s}")
            stack.pop()
        elif kw == "set":
            if len(toks) < 2:
                raise ConfigSyntaxError(f"empty set near: {s}")
            cur.settings[toks[1]] = toks[2:]
        elif kw in ("unset", "append", "select", "unselect", "purge", "move", "delete"):
            # 'append'/'select' extend list values; others are rarely in exports
            if kw in ("append", "select") and len(toks) >= 2:
                cur.settings.setdefault(toks[1], []).extend(toks[2:])
            elif kw == "unset" and len(toks) >= 2:
                cur.settings.pop(toks[1], None)
        else:
            # unknown statements (e.g. 'abort') are ignored but never silently change order
            continue
    if len(stack) != 1:
        raise ConfigSyntaxError("unterminated config block at end of input")
    return root


def vdoms(root: Block) -> Dict[str, Block]:
    """Return the per-VDOM blocks; a single-VDOM config maps to {'root': root}."""
    vd = root.configs.get("vdom")
    if vd is None or not vd.edits:
        return {"root": root}
    out: Dict[str, Block] = {}
    for name, blk in vd.edits:
        if name in out:  # FortiOS repeats 'config vdom / edit X' sections; merge them
            merged = out[name]
            for p, b in blk.configs.items():
                merged.configs.setdefault(p, b)
        else:
            out[name] = blk
    # interface definitions live outside the vdom blocks ('config global' or top level)
    sources = [root]
    if "global" in root.configs:
        sources.insert(0, root.configs["global"])
    for src in sources:
        if "system interface" in src.configs:
            for b in out.values():
                b.configs.setdefault("system interface", src.configs["system interface"])
    return out
