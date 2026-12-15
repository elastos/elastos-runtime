#!/usr/bin/env python3
"""Shared stateful lexer and helpers for scanning non-test Rust production code."""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import re

CFG_START_RE = re.compile(r"^\s*#\[cfg\(")
BLOCK_KEYWORDS = frozenset(
    {"mod", "fn", "struct", "enum", "union", "trait", "impl", "if", "match", "loop", "for", "while"}
)
LEADING_MODIFIERS = frozenset({"pub", "async", "unsafe", "const", "default", "extern"})


@dataclass(frozen=True)
class ProdLine:
    lineno: int
    raw: str
    no_comments: str
    no_comments_or_strings: str


def is_test_path(rel_posix: str) -> bool:
    """Return True for dedicated test files and test directories."""
    parts = rel_posix.split("/")
    if "tests" in parts or "gateway_tests" in parts:
        return True
    name = parts[-1]
    return name in ("tests.rs", "test_support.rs") or name.endswith(("_tests.rs", "_test.rs"))


def iter_rust_prod_files(root: Path, subdirs: tuple[str, ...]) -> list[Path]:
    """Walk subdirs for non-test .rs files, skipping target build directories."""
    found: list[Path] = []
    for sub in subdirs:
        base = root / sub
        if not base.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames[:] = sorted(
                d
                for d in dirnames
                if d not in ("target", "target-build", ".git", "tests", "gateway_tests")
            )
            for fn in sorted(filenames):
                if not fn.endswith(".rs"):
                    continue
                path = Path(dirpath) / fn
                rel = path.relative_to(root).as_posix()
                if not is_test_path(rel):
                    found.append(path)
    return found


def split_pure_test_cfg(line: str) -> str | None:
    """If line starts with pure #[cfg(test)] or #[cfg(all(..., test))], return trailing text on same line."""
    m = CFG_START_RE.match(line)
    if not m:
        return None
    depth = 1
    idx = m.end()
    n = len(line)
    while idx < n and depth > 0:
        ch = line[idx]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        idx += 1
    if depth != 0:
        return None
    after_paren = line[idx:].lstrip()
    if not after_paren.startswith("]"):
        return None
    inner = line[m.end() : idx - 1].strip()
    rest = after_paren[1:]
    if inner == "test":
        return rest
    if inner.startswith("all(") and inner.endswith(")"):
        body = inner[4:-1]
        depth = 0
        parts: list[str] = []
        cur: list[str] = []
        for ch in body:
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth = max(0, depth - 1)
            elif ch == "," and depth == 0:
                parts.append("".join(cur).strip())
                cur = []
                continue
            cur.append(ch)
        if cur:
            parts.append("".join(cur).strip())
        if "test" in parts:
            return rest
    return None


def _raw_string_prefix_hashes(text: str, i: int) -> tuple[int, int] | None:
    """If text[i:] starts r#*" or br#*", return (quote_index, hash_count)."""
    n = len(text)
    j = i
    if text[j : j + 2] in ("br", "rb") and j + 2 < n:
        j += 2
    elif text[j] == "r":
        j += 1
    else:
        return None
    # Make sure 'r' / 'br' isn't the tail of an identifier.
    if i > 0 and (text[i - 1].isalnum() or text[i - 1] == "_"):
        return None
    hashes = 0
    while j < n and text[j] == "#":
        hashes += 1
        j += 1
    if j < n and text[j] == '"':
        return (j, hashes)
    return None


def _consume_char_literal_end(text: str, i: int) -> int | None:
    """If text[i:] is a Rust char/byte literal ('a', '\\'', '\\x7f', '\\u{...}'), return index after closing '."""
    n = len(text)
    if i + 2 >= n or text[i] != "'":
        return None
    if text[i + 1] == "\\":
        j = i + 2
        if j >= n:
            return None
        if text[j] == "u" and j + 1 < n and text[j + 1] == "{":
            close = text.find("}", j + 2)
            if close != -1 and close + 1 < n and text[close + 1] == "'":
                return close + 2
            return None
        if text[j] == "x" and j + 3 < n and text[j + 3] == "'":
            return j + 4
        if j + 1 < n and text[j + 1] == "'":
            return j + 2
        return None
    if text[i + 1] != "'" and text[i + 2] == "'":
        return i + 3
    return None


_NORMAL_STOP_RE = re.compile(
    r"//|/\*|\"|'|(?<![A-Za-z0-9_])(?:br|rb|r)#*\"|(?<![A-Za-z0-9_])b\""
)
_STRING_STOP_RE = re.compile(r'\\.|"')
_BLOCK_COMMENT_TOKEN_RE = re.compile(r"/\*|\*/")
_RAW_PREFIX_RE = re.compile(r"(br|rb|r)(#*)\"$")
_NON_NEWLINE_RE = re.compile(r"[^\n]")


def lex_lines(text: str) -> list[ProdLine]:
    """Lex Rust source into per-line comment-stripped and string-stripped forms."""
    lines_raw = text.splitlines()
    n = len(text)
    no_comments_parts: list[str] = []
    no_str_parts: list[str] = []

    def append_blanked(seg: str, *, keep_comments: bool) -> None:
        blanked = _NON_NEWLINE_RE.sub(" ", seg)
        no_comments_parts.append(seg if keep_comments else blanked)
        no_str_parts.append(blanked)

    i = 0
    while i < n:
        match = _NORMAL_STOP_RE.search(text, i)
        if match is None:
            tail = text[i:]
            no_comments_parts.append(tail)
            no_str_parts.append(tail)
            break

        start = match.start()
        if start > i:
            plain = text[i:start]
            no_comments_parts.append(plain)
            no_str_parts.append(plain)

        token = match.group(0)
        if token == "//":
            nl = text.find("\n", start + 2)
            end = n if nl == -1 else nl
            append_blanked(text[start:end], keep_comments=False)
            i = end
        elif token == "/*":
            depth = 1
            pos = start + 2
            while depth > 0:
                cm = _BLOCK_COMMENT_TOKEN_RE.search(text, pos)
                if cm is None:
                    pos = n
                    break
                depth += 1 if cm.group(0) == "/*" else -1
                pos = cm.end()
            append_blanked(text[start:pos], keep_comments=False)
            i = pos
        elif token == "'":
            end_idx = _consume_char_literal_end(text, start)
            if end_idx is not None:
                lit = text[start:end_idx]
                no_comments_parts.append(lit)
                no_str_parts.append("'" + " " * (len(lit) - 2) + "'")
                i = end_idx
            else:
                no_comments_parts.append("'")
                no_str_parts.append("'")
                i = start + 1
        elif token == '"' or token == 'b"':
            no_comments_parts.append(token)
            no_str_parts.append('"' if token == '"' else ' "')
            pos = match.end()
            body_end = n
            found_close = False
            while pos < n:
                sm = _STRING_STOP_RE.search(text, pos)
                if sm is None:
                    break
                if sm.group(0) == '"':
                    body_end = sm.start()
                    found_close = True
                    break
                pos = sm.end()
            append_blanked(text[match.end() : body_end], keep_comments=True)
            if found_close:
                no_comments_parts.append('"')
                no_str_parts.append('"')
                i = body_end + 1
            else:
                i = n
        else:
            raw_m = _RAW_PREFIX_RE.match(token)
            assert raw_m is not None
            hashes = len(raw_m.group(2))
            closer = '"' + "#" * hashes
            no_comments_parts.append(token)
            no_str_parts.append('"' + " " * (len(token) - 1))
            close_idx = text.find(closer, match.end())
            if close_idx == -1:
                append_blanked(text[match.end() :], keep_comments=True)
                i = n
            else:
                append_blanked(text[match.end() : close_idx], keep_comments=True)
                no_comments_parts.append(closer)
                no_str_parts.append('"' + " " * hashes)
                i = close_idx + len(closer)

    nc_lines = "".join(no_comments_parts).splitlines()
    ns_lines = "".join(no_str_parts).splitlines()
    result: list[ProdLine] = []
    for idx, raw in enumerate(lines_raw):
        nc = nc_lines[idx] if idx < len(nc_lines) else ""
        ns = ns_lines[idx] if idx < len(ns_lines) else ""
        result.append(ProdLine(lineno=idx + 1, raw=raw, no_comments=nc, no_comments_or_strings=ns))
    return result


def _scan_cfg_item_end(
    lexed: list[ProdLine], start_i: int, first_chunk: str
) -> int:
    """Return index of first ProdLine after the #[cfg(...)] item starting at start_i."""
    total = len(lexed)
    brace_depth = 0
    paren_depth = 0
    bracket_depth = 0
    angle_depth = 0
    saw_brace = False
    expect_block_or_semi = False
    item_kind_decided = False

    def scan_chunk(chunk: str, allow_enclosing_stop: bool) -> int | None:
        nonlocal brace_depth, paren_depth, bracket_depth, angle_depth
        nonlocal saw_brace, expect_block_or_semi, item_kind_decided
        k = 0
        n = len(chunk)
        while k < n:
            two = chunk[k : k + 2]
            if two in ("->", "=>", "<=", ">=", "<<") or (two == ">>" and angle_depth == 0):
                k += 2
                continue
            if two == "r#" and k + 2 < n and (chunk[k + 2].isalpha() or chunk[k + 2] == "_"):
                end = k + 3
                while end < n and (chunk[end].isalnum() or chunk[end] == "_"):
                    end += 1
                if (
                    not item_kind_decided
                    and brace_depth == 0
                    and paren_depth == 0
                    and bracket_depth == 0
                    and angle_depth == 0
                ):
                    item_kind_decided = True
                k = end
                continue
            ch = chunk[k]
            if ch.isalpha() or ch == "_":
                end = k + 1
                while end < n and (chunk[end].isalnum() or chunk[end] == "_"):
                    end += 1
                word = chunk[k:end]
                if (
                    brace_depth == 0
                    and paren_depth == 0
                    and bracket_depth == 0
                    and angle_depth == 0
                ):
                    if word == "where":
                        expect_block_or_semi = True
                    if not item_kind_decided and word not in LEADING_MODIFIERS:
                        item_kind_decided = True
                        if word in BLOCK_KEYWORDS:
                            expect_block_or_semi = True
                k = end
                continue
            if ch == "{":
                brace_depth += 1
                saw_brace = True
                item_kind_decided = True
            elif ch == "}":
                brace_depth -= 1
                if saw_brace and brace_depth <= 0:
                    return 1
                if not saw_brace and brace_depth < 0:
                    return 0 if allow_enclosing_stop else 1
            elif ch == "(":
                paren_depth += 1
            elif ch == ")":
                paren_depth -= 1
                if not saw_brace and paren_depth < 0:
                    return 0 if allow_enclosing_stop else 1
            elif ch == "[":
                bracket_depth += 1
            elif ch == "]":
                bracket_depth -= 1
                if not saw_brace and bracket_depth < 0:
                    return 0 if allow_enclosing_stop else 1
            elif ch == "<":
                angle_depth += 1
            elif ch == ">":
                if angle_depth > 0:
                    angle_depth -= 1
            elif (
                ch == ";"
                and brace_depth == 0
                and paren_depth == 0
                and bracket_depth == 0
            ):
                return 1
            elif (
                ch == ","
                and not expect_block_or_semi
                and brace_depth == 0
                and paren_depth == 0
                and bracket_depth == 0
                and angle_depth == 0
            ):
                return 1
            k += 1
        return None

    if first_chunk.strip():
        res = scan_chunk(first_chunk, allow_enclosing_stop=False)
        if res is not None:
            return start_i + res

    j = start_i + 1
    while j < total:
        res = scan_chunk(lexed[j].no_comments_or_strings, allow_enclosing_stop=True)
        if res is not None:
            return j + res
        j += 1
    return total


def non_test_lines(path: Path) -> list[ProdLine]:
    """Return ProdLine entries outside pure #[cfg(test)] / #[cfg(all(..., test))] items."""
    lexed = lex_lines(path.read_text(encoding="utf-8", errors="replace"))
    out: list[ProdLine] = []
    i = 0
    total = len(lexed)
    while i < total:
        trailing = split_pure_test_cfg(lexed[i].no_comments)
        if trailing is not None:
            trailing_ns = split_pure_test_cfg(lexed[i].no_comments_or_strings) or ""
            i = _scan_cfg_item_end(lexed, i, trailing_ns)
            continue
        out.append(lexed[i])
        i += 1
    return out
