"""Filesystem scanning.

Walks a directory (or single file), skips binaries, oversized files and
ignored paths, then runs every rule line by line. Each match is annotated
with its file, line, column and a masked context snippet.
"""

from __future__ import annotations

import fnmatch
import os
import stat
from typing import Iterable, List, Optional

from .rules import RULES, SecretMatch, compile_rule, match_line

#: Directories always skipped unless --no-default-ignores is passed.
DEFAULT_IGNORE_DIRS = {
    ".git", ".hg", ".svn", ".venv", "venv", "env", "__pycache__",
    "node_modules", ".tox", ".nox", "dist", "build", ".pytest_cache",
    ".mypy_cache", ".ruff_cache", ".idea", ".vscode", ".github",
}

#: File globs always skipped (by basename) unless --no-default-ignores.
DEFAULT_IGNORE_GLOBS = [
    "*.pyc", "*.pyo", "*.so", "*.dylib", "*.dll", "*.exe", "*.png", "*.jpg",
    "*.jpeg", "*.gif", "*.webp", "*.ico", "*.woff", "*.woff2", "*.ttf",
    "*.eot", "*.pdf", "*.zip", "*.gz", "*.tgz", "*.bz2", "*.xz", "*.7z",
    "*.rar", "*.tar", "*.lock", "*.class", "*.o", "*.a", "*.min.js",
]

DEFAULT_MAX_SIZE = 5 * 1024 * 1024  # 5 MiB

_BINARY_SAMPLE = 8192


class ScanOptions:
    def __init__(
        self,
        *,
        ignore: Optional[List[str]] = None,
        no_default_ignores: bool = False,
        max_size: int = DEFAULT_MAX_SIZE,
    ) -> None:
        self.ignore = list(ignore or [])
        self.no_default_ignores = no_default_ignores
        self.max_size = max_size

    def _ignored_dirs(self) -> set:
        if self.no_default_ignores:
            return set()
        return set(DEFAULT_IGNORE_DIRS)

    def _ignored_globs(self) -> List[str]:
        globs = list(self.ignore)
        if not self.no_default_ignores:
            globs += DEFAULT_IGNORE_GLOBS
        return globs


def _is_binary(data: bytes) -> bool:
    sample = data[:_BINARY_SAMPLE]
    if b"\x00" in sample:
        return True
    # Ratio of control chars (excluding common whitespace).
    controls = sum(1 for b in sample if b < 32 and b not in (9, 10, 13))
    return bool(sample) and controls / len(sample) > 0.30


def _iter_text_files(
    path: str,
    opts: ScanOptions,
) -> Iterable[tuple]:
    """Yield ``(relpath, abspath)`` for candidate text files."""
    ignore_dirs = opts._ignored_dirs()
    globs = opts._ignored_globs()

    def ignored(rel: str, base: str) -> bool:
        for g in globs:
            if fnmatch.fnmatch(rel, g) or fnmatch.fnmatch(base, g):
                return True
        return False

    if os.path.isfile(path):
        base = os.path.basename(path)
        if not ignored(path, base):
            yield base, path
        return

    for root, dirs, files in os.walk(path):
        rel_root = os.path.relpath(root, path) if root != path else ""
        dirs[:] = [
            d for d in dirs
            if d not in ignore_dirs
            and not any(
                fnmatch.fnmatch(os.path.join(rel_root, d), g)
                or fnmatch.fnmatch(d, g)
                for g in globs
            )
        ]
        for name in files:
            rel = os.path.join(rel_root, name) if rel_root else name
            if ignored(rel, name):
                continue
            abspath = os.path.join(root, name)
            yield rel, abspath


def _scan_bytes(
    data: bytes,
    *,
    relpath: str,
    decode_errors: str = "replace",
) -> List[SecretMatch]:
    if _is_binary(data):
        return []
    text = data.decode("utf-8", errors=decode_errors)
    matches: List[SecretMatch] = []
    seen: set = set()
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        line_matches: List[SecretMatch] = []
        for rule in RULES:
            for m in match_line(raw_line, rule):
                key = (lineno, rule.rule_id, m.secret)
                if key in seen:
                    continue
                seen.add(key)
                line_matches.append(m)
        # When a specific provider rule matched a secret, drop the generic
        # key-value duplicate for the same secret on the same line.
        specific = {m.secret for m in line_matches if m.rule_id != "key-value"}
        for m in line_matches:
            if m.rule_id == "key-value" and m.secret in specific:
                continue
            m.file = relpath
            m.line = lineno
            m.context = _context_line(raw_line, m.column, m.secret)
            matches.append(m)
    return matches


def _context_line(line: str, column: int, secret: str) -> str:
    """Return the source line with every occurrence of *secret* masked."""
    ctx = line.replace(secret, "********")
    ctx = ctx.strip()
    if len(ctx) > 200:
        ctx = ctx[:200] + "..."
    return ctx


def scan(path: str, opts: Optional[ScanOptions] = None) -> List[SecretMatch]:
    """Scan a file or directory tree. Returns every match found."""
    opts = opts or ScanOptions()
    matches: List[SecretMatch] = []
    for rel, abspath in _iter_text_files(path, opts):
        try:
            st = os.stat(abspath)
        except OSError:
            continue
        # Only regular files are read; FIFOs, sockets and devices could block.
        if not stat.S_ISREG(st.st_mode):
            continue
        if st.st_size > opts.max_size:
            continue
        try:
            with open(abspath, "rb") as fh:
                data = fh.read()
        except OSError:
            continue
        file_matches = _scan_bytes(data, relpath=rel)
        matches.extend(file_matches)
    return sorted(matches, key=lambda m: (m.file, m.line, m.column))


def scanned_file_count(path: str, opts: Optional[ScanOptions] = None) -> int:
    """Number of candidate text files the scan would read (for reporting)."""
    opts = opts or ScanOptions()
    return sum(1 for _ in _iter_text_files(path, opts))
