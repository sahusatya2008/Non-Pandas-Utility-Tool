import os
import stat

import pytest

from secretscan.scanner import (
    DEFAULT_MAX_SIZE,
    ScanOptions,
    scan,
    scanned_file_count,
)
from conftest import FAKE_GITHUB


def test_scan_single_file(tmp_path, make_file):
    f = make_file("config.py", 'TOKEN = "%s"\nplain = 1\n' % FAKE_GITHUB)
    matches = scan(str(f))
    assert len(matches) == 1
    m = matches[0]
    assert m.file == "config.py"
    assert m.line == 1
    assert m.column >= 1
    assert m.secret == FAKE_GITHUB
    assert "********" in m.context


def test_scan_directory_recurses(tmp_path, make_file):
    make_file("src/a.py", 'x = "%s"' % FAKE_GITHUB)
    make_file("src/nested/b.yml", 'x = "%s"' % FAKE_GITHUB)
    make_file("docs/readme.md", "no secrets here")
    matches = scan(str(tmp_path))
    assert len(matches) == 2
    assert {m.file for m in matches} == {"src/a.py", "src/nested/b.yml"}


def test_binary_file_skipped(tmp_path):
    p = tmp_path / "blob.bin"
    p.write_bytes(b"\x00\x01\x02" + FAKE_GITHUB.encode())
    assert scan(str(p)) == []


def test_oversized_file_skipped(tmp_path):
    p = tmp_path / "big.txt"
    p.write_text(FAKE_GITHUB + " " * DEFAULT_MAX_SIZE)
    assert scan(str(p)) == []


def test_ignore_glob(tmp_path, make_file):
    make_file("a.py", 'x = "%s"' % FAKE_GITHUB)
    make_file("b.test", 'x = "%s"' % FAKE_GITHUB)
    opts = ScanOptions(ignore=["*.test"])
    matches = scan(str(tmp_path), opts)
    assert [m.file for m in matches] == ["a.py"]


def test_default_ignored_dirs(tmp_path, make_file):
    make_file(".git/config", 'x = "%s"' % FAKE_GITHUB)
    make_file("node_modules/pkg/index.js", 'x = "%s"' % FAKE_GITHUB)
    make_file("keep.py", 'x = "%s"' % FAKE_GITHUB)
    matches = scan(str(tmp_path))
    assert [m.file for m in matches] == ["keep.py"]


def test_no_default_ignores(tmp_path, make_file):
    make_file(".git/config", 'x = "%s"' % FAKE_GITHUB)
    opts = ScanOptions(no_default_ignores=True)
    matches = scan(str(tmp_path), opts)
    assert [m.file for m in matches] == [".git/config"]


def test_matches_sorted_by_location(tmp_path, make_file):
    make_file("a.py", 'first = "%s"\nsecond = "%s"\n' % (FAKE_GITHUB, FAKE_GITHUB))
    matches = scan(str(tmp_path))
    assert matches[0].line == 1
    assert matches[1].line == 2


def test_scanned_file_count(tmp_path, make_file):
    make_file("a.py", "1")
    make_file("b.py", "2")
    make_file("c.bin", "\x00\x01")
    assert scanned_file_count(str(tmp_path)) == 3


def test_context_masks_every_occurrence(tmp_path, make_file):
    make_file("a.py", 'x = "%s"  # %s' % (FAKE_GITHUB, FAKE_GITHUB))
    matches = scan(str(tmp_path))
    assert matches[0].context.count("********") >= 2
    assert FAKE_GITHUB not in matches[0].context


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="requires POSIX named pipes")
def test_fifo_skipped_without_hanging(tmp_path, make_file):
    make_file("a.py", 'x = "%s"' % FAKE_GITHUB)
    fifo = tmp_path / "pipe"
    os.mkfifo(str(fifo))
    matches = scan(str(tmp_path))
    assert [m.file for m in matches] == ["a.py"]


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="requires symlinks")
def test_symlink_to_non_regular_file_skipped(tmp_path, make_file):
    target = tmp_path / "target.txt"
    target.write_text('x = "%s"' % FAKE_GITHUB)
    link = tmp_path / "link.txt"
    link.symlink_to(str(target))
    assert os.stat(str(link)) and stat.S_ISREG(os.stat(str(link)).st_mode)
    matches = scan(str(link))
    assert len(matches) == 1
