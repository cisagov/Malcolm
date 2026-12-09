# -*- coding: utf-8 -*-

# Copyright (c) 2026 Battelle Energy Alliance, LLC.  All rights reserved.

"""
Regression tests for file_processor() in
filebeat/scripts/filebeat-watch-zeeklogs-uploads-folder.py.

The watcher runs as root and handles entries in the zeek upload directory.
These tests check that it never follows a link or acts on a path that has
changed underneath it: symlinks and other non-regular entries are removed
without being opened, ownership and the copy go through a descriptor opened
with O_NOFOLLOW, the destination is created exclusively, and the source is
unlinked only if it is still the file that was opened.

magic, malcolm_utils and watch_common are replaced with stubs so the script
can be loaded without the filebeat image. The magic stub recognizes gzip and
the EVTX header, which is all these tests need. upload_file_ops is loaded from
shared/bin; the helpers themselves are unit-tested in test_upload_file_ops.py.

In the shipped compose files the watched directory and the destination are on
one bind mount in the filebeat container, so uploads are placed with a hard
link. Tests that use the cross_device fixture make os.link fail with EXDEV to
cover a deployment that mounts them separately.

Checks that a symlink target's ownership is unchanged need root, since only
root can chown to another user; they are skipped otherwise. Linux only.
"""

import errno
import gzip
import importlib.util
import logging
import os
import stat
import sys
import threading
import types
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "filebeat" / "scripts" / "filebeat-watch-zeeklogs-uploads-folder.py"
UPLOAD_FILE_OPS = REPO / "shared" / "bin" / "upload_file_ops.py"

IS_ROOT = os.geteuid() == 0
UID, GID = (1234, 2345) if IS_ROOT else (os.geteuid(), os.getegid())
requires_root = pytest.mark.skipif(not IS_ROOT, reason="chown to another user requires root")


def _magic_from_buffer(buf, mime=False):
    if buf[:2] == b"\x1f\x8b":
        return "application/gzip" if mime else "gzip compressed data"
    if buf[:7] == b"ElfFile":
        return "application/octet-stream" if mime else "MS Windows Vista Event Log"
    return "text/plain" if mime else "ASCII text"


def _stub_modules():
    magic = types.ModuleType("magic")
    magic.from_buffer = _magic_from_buffer
    # path-based detection, present so a regression to it is caught by the tests rather than
    # failing with an AttributeError
    magic.from_file = lambda path, mime=False: _magic_from_buffer(Path(path).read_bytes()[:1048576], mime)

    utils = types.ModuleType("malcolm_utils")
    utils.str2bool = lambda v: v
    utils.remove_suffix = lambda s, x: s[: -len(x)] if x and s.endswith(x) else s
    utils.set_logging = lambda *a, **k: 0
    utils.get_verbosity_env_var_count = lambda n: 0

    watch = types.ModuleType("watch_common")
    watch.ASSUME_CLOSED_SEC_DEFAULT = 10
    watch.WatchAndProcessDirectory = lambda *a, **k: None

    spec = importlib.util.spec_from_file_location("upload_file_ops", UPLOAD_FILE_OPS)
    ops = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ops)

    return {"magic": magic, "malcolm_utils": utils, "watch_common": watch, "upload_file_ops": ops}


@pytest.fixture
def watcher(monkeypatch):
    for name, mod in _stub_modules().items():
        monkeypatch.setitem(sys.modules, name, mod)
    spec = importlib.util.spec_from_file_location("filebeat_upload_watcher", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    monkeypatch.setattr(mod.time, "sleep", lambda s: None)
    return mod


@pytest.fixture
def cross_device(watcher, monkeypatch):
    def link(src, dst, *args, **kwargs):
        raise OSError(errno.EXDEV, os.strerror(errno.EXDEV), src, None, dst)

    monkeypatch.setattr(watcher.os, "link", link)


@pytest.fixture
def dirs(tmp_path):
    upload = tmp_path / "upload"
    dest = tmp_path / "zeek"
    upload.mkdir()
    dest.mkdir()
    victim = tmp_path / "victim"
    victim.write_text("secret")
    if IS_ROOT:
        os.chown(victim, 0, 0)
    return types.SimpleNamespace(root=tmp_path, upload=upload, dest=dest, victim=victim)


def _process(watcher, path, dest):
    watcher.file_processor(
        str(path),
        mime_types=watcher.SUPPORTED_MIME_TYPES,
        file_types=watcher.SUPPORTED_FILE_TYPE_REGEXES,
        uid=UID,
        gid=GID,
        destination=str(dest),
        logger=logging,
    )


def _write_gz(path, data=b"zeek log data"):
    with gzip.open(path, "wb") as f:
        f.write(data)
    return path


def _owner(path):
    st = os.stat(path)
    return (st.st_uid, st.st_gid)


# ---------------------------------------------------------------------------
# normal processing


def test_archive_is_placed_by_hard_link(watcher, dirs):
    src = _write_gz(dirs.upload / "logs.tar.gz")
    ino = os.stat(src).st_ino
    _process(watcher, src, dirs.dest)
    target = dirs.dest / "logs.tar.gz"
    assert not os.path.lexists(src)
    st = os.stat(target)
    assert st.st_ino == ino and st.st_nlink == 1
    assert (st.st_uid, st.st_gid) == (UID, GID)


def test_archive_is_copied_across_devices(watcher, dirs, cross_device):
    src = _write_gz(dirs.upload / "logs.tar.gz")
    os.chmod(src, 0o640)
    os.utime(src, (1000000000, 1000000000))
    original = src.read_bytes()

    _process(watcher, src, dirs.dest)

    target = dirs.dest / "logs.tar.gz"
    assert not os.path.lexists(src)
    assert target.read_bytes() == original
    st = os.stat(target)
    assert (st.st_uid, st.st_gid) == (UID, GID)
    assert stat.S_IMODE(st.st_mode) == 0o640
    assert int(st.st_mtime) == 1000000000


def test_name_collision_inserts_counter(watcher, dirs):
    for _ in range(3):
        _process(watcher, _write_gz(dirs.upload / "logs.tar.gz"), dirs.dest)
    assert sorted(os.listdir(dirs.dest)) == ["logs.1.tar.gz", "logs.2.tar.gz", "logs.tar.gz"]


def test_evtx_matched_by_file_type(watcher, dirs):
    src = dirs.upload / "security.evtx"
    src.write_bytes(b"ElfFile\0" + b"\0" * 120)
    _process(watcher, src, dirs.dest)
    assert (dirs.dest / "security.evtx").is_file()
    assert not os.path.lexists(src)


def test_unsupported_type_is_deleted(watcher, dirs):
    src = dirs.upload / "notes.txt"
    src.write_text("hello")
    _process(watcher, src, dirs.dest)
    assert not os.path.lexists(src)
    assert os.listdir(dirs.dest) == []


def test_directory_is_left_alone(watcher, dirs):
    sub = dirs.upload / "subdir"
    sub.mkdir()
    _process(watcher, sub, dirs.dest)
    assert sub.is_dir()


# ---------------------------------------------------------------------------
# non-regular entries


@requires_root
def test_symlink_target_ownership_unchanged(watcher, dirs):
    link = dirs.upload / "evil.tar.gz"
    link.symlink_to(dirs.victim)
    _process(watcher, link, dirs.dest)
    assert _owner(dirs.victim) == (0, 0)


def test_symlink_is_removed_not_followed(watcher, dirs):
    link = dirs.upload / "evil.tar.gz"
    link.symlink_to(dirs.victim)
    _process(watcher, link, dirs.dest)
    assert not os.path.lexists(link)
    assert dirs.victim.read_text() == "secret"
    assert os.listdir(dirs.dest) == []


def test_symlink_to_archive_is_not_copied(watcher, dirs):
    secret = _write_gz(dirs.root / "secret.gz", b"not for indexing")
    link = dirs.upload / "x.gz"
    link.symlink_to(secret)
    _process(watcher, link, dirs.dest)
    assert not os.path.lexists(link)
    assert os.listdir(dirs.dest) == []


def test_dangling_symlink_is_removed(watcher, dirs):
    link = dirs.upload / "dangle.gz"
    link.symlink_to("/nonexistent/path")
    _process(watcher, link, dirs.dest)
    assert not os.path.lexists(link)


def test_fifo_is_removed_without_blocking(watcher, dirs):
    fifo = dirs.upload / "pipe.gz"
    os.mkfifo(fifo)
    worker = threading.Thread(target=_process, args=(watcher, fifo, dirs.dest), daemon=True)
    worker.start()
    worker.join(5)
    assert not worker.is_alive(), "file_processor blocked on a fifo"
    assert not os.path.lexists(fifo)


# ---------------------------------------------------------------------------
# entries that change during processing


def test_swap_to_symlink_before_open(watcher, dirs, monkeypatch):
    src = _write_gz(dirs.upload / "race.gz")
    real_open = os.open

    def racing_open(path, flags, *args):
        if os.fspath(path) == str(src):
            os.unlink(src)
            os.symlink(dirs.victim, src)
        return real_open(path, flags, *args)

    monkeypatch.setattr(watcher.os, "open", racing_open)
    _process(watcher, src, dirs.dest)

    assert dirs.victim.read_text() == "secret"
    assert os.listdir(dirs.dest) == []
    if IS_ROOT:
        assert _owner(dirs.victim) == (0, 0)


def test_replaced_entry_is_not_unlinked(watcher, dirs, monkeypatch):
    _replaced_entry(watcher, dirs, monkeypatch)


def test_replaced_entry_is_not_unlinked_across_devices(watcher, dirs, monkeypatch, cross_device):
    _replaced_entry(watcher, dirs, monkeypatch)


def _replaced_entry(watcher, dirs, monkeypatch):
    src = _write_gz(dirs.upload / "swap.gz")
    real_pread = os.pread
    state = {"done": False}

    def swapping_pread(fd, n, offset):
        data = real_pread(fd, n, offset)
        if not state["done"]:
            state["done"] = True
            os.unlink(src)
            src.write_text("someone else's upload")
        return data

    monkeypatch.setattr(watcher.os, "pread", swapping_pread)
    _process(watcher, src, dirs.dest)

    assert src.read_text() == "someone else's upload"
    assert (dirs.dest / "swap.gz").is_file()


def test_planted_destination_symlink_not_written_through(watcher, dirs):
    (dirs.dest / "plant.gz").symlink_to(dirs.victim)
    _process(watcher, _write_gz(dirs.upload / "plant.gz"), dirs.dest)
    assert dirs.victim.read_text() == "secret"
    assert (dirs.dest / "plant.1.gz").is_file()



def test_large_archive_copied(watcher, dirs, cross_device):
    src = dirs.upload / "big.tar.gz"
    data = b"\x1f\x8b" + os.urandom(3 * 1024 * 1024 + 17)
    src.write_bytes(data)
    _process(watcher, src, dirs.dest)
    assert (dirs.dest / "big.tar.gz").read_bytes() == data
    assert not os.path.lexists(src)
