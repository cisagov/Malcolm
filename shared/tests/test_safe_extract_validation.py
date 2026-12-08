"""Unit tests for safe-extract.py's per-entry validation and its optional python-magic import."""

import gzip
import importlib.util
import io
import os
from pathlib import Path
import sys
import tarfile
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[2]


def load_extractor(name):
    pytest.importorskip("libarchive.extract")
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts/safe-extract.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def extractor():
    return load_extractor("safe_extract_validation_test")


@pytest.fixture
def dest(tmp_path):
    path = tmp_path / "dest"
    path.mkdir()
    return os.path.realpath(path)


def entry(kind="file", linkpath=""):
    """Stand-in for a libarchive ArchiveEntry with just the attributes the validator reads."""
    return SimpleNamespace(
        isblk=kind == "blk",
        ischr=kind == "chr",
        isfifo=kind == "fifo",
        issock=kind == "sock",
        issym=kind == "symlink",
        islnk=kind == "hardlink",
        isdir=kind == "dir",
        linkpath=linkpath,
    )


def test_bomb_errors_are_unsafe_archive_errors(extractor):
    assert issubclass(extractor.ArchiveBombError, extractor.UnsafeArchiveError)


@pytest.mark.parametrize(
    "path,expected",
    [
        ("{root}", True),
        ("{root}/child", True),
        ("{root}/a/b/c", True),
        ("{root}-sibling", False),
        ("{root}-sibling/child", False),
        ("{parent}", False),
        ("/", False),
        ("relative/path", False),
    ],
)
def test_is_within(extractor, tmp_path, path, expected):
    root = str(tmp_path / "root")
    assert extractor._is_within(path.format(root=root, parent=str(tmp_path)), root) is expected


@pytest.mark.parametrize(
    "pathname,item,message",
    [
        ("", entry(), "absolute or empty path"),
        ("/etc/passwd", entry(), "absolute or empty path"),
        ("\\windows\\path", entry(), "absolute or empty path"),
        ("../escape", entry(), "resolves outside dest"),
        ("a/../../escape", entry(), "resolves outside dest"),
        ("../escape/", entry("dir"), "resolves outside dest"),
        ("disk", entry("blk"), "device node, FIFO, or socket"),
        ("null", entry("chr"), "device node, FIFO, or socket"),
        ("pipe", entry("fifo"), "device node, FIFO, or socket"),
        ("sock", entry("sock"), "device node, FIFO, or socket"),
        ("link", entry("symlink", ""), "absolute or empty link target"),
        ("link", entry("symlink", "/etc"), "absolute or empty link target"),
        ("link", entry("symlink", "\\etc"), "absolute or empty link target"),
        ("link", entry("symlink", ".."), "link target resolves outside dest"),
        ("a/b/link", entry("symlink", "../../.."), "link target resolves outside dest"),
        ("link", entry("hardlink", ""), "absolute or empty link target"),
        ("link", entry("hardlink", "/etc/shadow"), "absolute or empty link target"),
        ("link", entry("hardlink", "../escape"), "link target resolves outside dest"),
    ],
)
def test_validate_rejects(extractor, dest, pathname, item, message):
    with pytest.raises(extractor.UnsafeArchiveError, match=message):
        extractor._validate_libarchive_entry(item, pathname, dest)


@pytest.mark.parametrize(
    "pathname,item",
    [
        ("file.log", entry()),
        ("a/b/c.log", entry()),
        ("./file.log", entry()),
        ("dir/", entry("dir")),
        ("link", entry("symlink", "file.log")),
        ("link", entry("symlink", ".")),
        ("a/b/link", entry("symlink", "../c.log")),
        ("a/b/link", entry("symlink", "../../c.log")),
        ("a/hard", entry("hardlink", "a/c.log")),
    ],
)
def test_validate_accepts_and_returns_resolved_target(extractor, dest, pathname, item):
    target = extractor._validate_libarchive_entry(item, pathname, dest)
    assert target == os.path.realpath(os.path.join(dest, pathname))


def test_symlink_and_hardlink_targets_resolve_from_different_bases(extractor, dest):
    # "../c.log" from a/b/ stays inside for a symlink (relative to the link's directory),
    # but escapes for a hardlink (relative to the archive root)
    extractor._validate_libarchive_entry(entry("symlink", "../c.log"), "a/b/link", dest)
    with pytest.raises(extractor.UnsafeArchiveError, match="link target resolves outside dest"):
        extractor._validate_libarchive_entry(entry("hardlink", "../c.log"), "a/b/link", dest)


def test_link_target_falls_back_to_linkname(extractor, dest):
    item = entry("symlink")
    del item.linkpath
    item.linkname = "../escape"
    with pytest.raises(extractor.UnsafeArchiveError, match="link target resolves outside dest"):
        extractor._validate_libarchive_entry(item, "link", dest)


def test_symlinks_already_on_disk_are_followed(extractor, dest, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    os.symlink(outside, os.path.join(dest, "pivot"))

    with pytest.raises(extractor.UnsafeArchiveError, match="resolves outside dest"):
        extractor._validate_libarchive_entry(entry(), "pivot/evil.txt", dest)
    with pytest.raises(extractor.UnsafeArchiveError, match="link target resolves outside dest"):
        extractor._validate_libarchive_entry(entry("symlink", "pivot"), "innocent", dest)


def _tarball(path, name, data):
    with tarfile.open(path, "w:gz") as output:
        info = tarfile.TarInfo(name)
        info.size = len(data)
        output.addfile(info, io.BytesIO(data))
    return path


def test_runs_without_python_magic_for_compressed_tarballs(monkeypatch, tmp_path):
    # a None entry in sys.modules makes `import magic` raise ImportError
    monkeypatch.setitem(sys.modules, "magic", None)
    extractor = load_extractor("safe_extract_no_magic_test")
    assert extractor.magic is None

    archive = _tarball(tmp_path / "logs.tar.gz", "conn.log", b"contents\n")
    dest = tmp_path / "out"
    extractor.safe_extract(str(archive), str(dest))

    assert (dest / "conn.log").read_bytes() == b"contents\n"


def test_without_python_magic_other_formats_fail_and_clean_up(monkeypatch, tmp_path):
    monkeypatch.setitem(sys.modules, "magic", None)
    extractor = load_extractor("safe_extract_no_magic_test")

    archive = tmp_path / "conn.log.gz"
    archive.write_bytes(gzip.compress(b"contents\n"))
    dest = tmp_path / "out"
    with pytest.raises(RuntimeError, match="python-magic is required"):
        extractor.safe_extract(str(archive), str(dest))

    assert not dest.exists()


def test_safe_extract_restores_working_directory(extractor, tmp_path):
    archive = _tarball(tmp_path / "logs.tar.gz", "conn.log", b"contents\n")
    before = os.getcwd()

    extractor.safe_extract(str(archive), str(tmp_path / "out"))

    assert os.getcwd() == before


def test_safe_extract_restores_working_directory_on_failure(extractor, tmp_path):
    with tarfile.open(tmp_path / "bad.tar.gz", "w:gz") as output:
        info = tarfile.TarInfo("escape")
        info.type = tarfile.SYMTYPE
        info.linkname = "/etc"
        output.addfile(info)
    before = os.getcwd()

    with pytest.raises(extractor.UnsafeArchiveError):
        extractor.safe_extract(str(tmp_path / "bad.tar.gz"), str(tmp_path / "out"))

    assert os.getcwd() == before
    assert not (tmp_path / "out").exists()
