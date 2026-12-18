# -*- coding: utf-8 -*-

# Copyright (c) 2026 Battelle Energy Alliance, LLC.  All rights reserved.

"""
Unit tests for shared/bin/upload_file_ops.py, the helpers the root upload
watchers in pcap-monitor and filebeat use to handle entries in directories
other users can write to.

The module is standard library only, so it is loaded as-is. Tests that chown
to another user run only as root. Linux only (O_NOFOLLOW, mkfifo,
copy_file_range, sendfile).
"""

import errno
import importlib.util
import logging
import os
import stat
import threading
import types
from pathlib import Path

import pytest

MODULE = Path(__file__).resolve().parents[2] / "shared" / "bin" / "upload_file_ops.py"

IS_ROOT = os.geteuid() == 0
UID, GID = (1234, 2345) if IS_ROOT else (os.geteuid(), os.getegid())
requires_root = pytest.mark.skipif(not IS_ROOT, reason="chown to another user requires root")


@pytest.fixture
def ops():
    spec = importlib.util.spec_from_file_location("upload_file_ops_under_test", MODULE)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def dirs(tmp_path):
    ns = types.SimpleNamespace(
        root=tmp_path,
        src=tmp_path / "upload",
        dst=tmp_path / "dest",
        victim=tmp_path / "victim",
    )
    ns.src.mkdir()
    ns.dst.mkdir()
    ns.victim.write_text("secret")
    if IS_ROOT:
        os.chown(ns.victim, 0, 0)
    return ns


def _raising(err):
    def fn(*args, **kwargs):
        raise OSError(err, os.strerror(err))

    return fn


def _open(ops, path):
    fd, st = ops.open_nofollow(str(path))
    return fd, st


def _swap(path, make_replacement):
    # rename the original aside rather than unlinking it, so the filesystem can't hand its inode
    #   number straight to the replacement
    os.rename(path, path.with_name(path.name + ".replaced"))
    make_replacement(path)


# ---------------------------------------------------------------------------
# identity and opening


def test_same_directory_entry(ops, dirs):
    f = dirs.src / "a"
    f.write_text("x")
    st = os.lstat(f)
    assert ops.same_directory_entry(str(f), st)
    _swap(f, lambda p: p.write_text("y"))
    assert not ops.same_directory_entry(str(f), st)
    os.unlink(f)
    f.symlink_to(dirs.victim)
    assert not ops.same_directory_entry(str(f), st)
    os.unlink(f)
    assert not ops.same_directory_entry(str(f), st)


def test_open_nofollow_refuses_symlink(ops, dirs):
    link = dirs.src / "link"
    link.symlink_to(dirs.victim)
    with pytest.raises(OSError):
        ops.open_nofollow(str(link))


def test_open_nofollow_refuses_fifo_without_blocking(ops, dirs):
    fifo = dirs.src / "fifo"
    os.mkfifo(fifo)
    result = {}

    def attempt():
        try:
            ops.open_nofollow(str(fifo))
        except ValueError:
            result["refused"] = True

    worker = threading.Thread(target=attempt, daemon=True)
    worker.start()
    worker.join(5)
    assert not worker.is_alive() and result.get("refused")


def test_open_nofollow_detects_changed_entry(ops, dirs):
    f = dirs.src / "a"
    f.write_text("x")
    before = os.lstat(f)
    _swap(f, lambda p: p.write_text("y"))
    with pytest.raises(ops.EntryChangedError):
        ops.open_nofollow(str(f), expected=before)


def test_open_watched_upload(ops, dirs):
    f = dirs.src / "a"
    f.write_text("x")
    fd, st = ops.open_watched_upload(str(f), logging, "test")
    os.close(fd)
    assert stat.S_ISREG(st.st_mode)

    d = dirs.src / "subdir"
    d.mkdir()
    assert ops.open_watched_upload(str(d), logging, "test") is None
    assert d.is_dir()

    link = dirs.src / "link"
    link.symlink_to(dirs.victim)
    assert ops.open_watched_upload(str(link), logging, "test") is None
    assert not os.path.lexists(link)

    fifo = dirs.src / "fifo"
    os.mkfifo(fifo)
    assert ops.open_watched_upload(str(fifo), logging, "test") is None
    assert not os.path.lexists(fifo)

    assert ops.open_watched_upload(str(dirs.src / "missing"), logging, "test") is None


def test_open_watched_upload_swap_to_symlink(ops, dirs, monkeypatch):
    f = dirs.src / "a"
    f.write_text("x")
    real_open = os.open

    def racing_open(path, flags, *args):
        if os.fspath(path) == str(f):
            _swap(f, lambda p: p.symlink_to(dirs.victim))
        return real_open(path, flags, *args)

    monkeypatch.setattr(ops.os, "open", racing_open)
    assert ops.open_watched_upload(str(f), logging, "test") is None
    monkeypatch.undo()
    assert not os.path.lexists(f)
    assert dirs.victim.read_text() == "secret"


def test_open_watched_upload_never_removes_directories(ops, dirs, monkeypatch):
    # a regular file swapped for a non-empty directory before the open is left alone
    f = dirs.src / "a"
    f.write_text("x")
    real_open = os.open

    def racing_open(path, flags, *args):
        if os.fspath(path) == str(f):
            os.unlink(f)
            f.mkdir()
            (f / "keep").write_text("someone else's")
        return real_open(path, flags, *args)

    monkeypatch.setattr(ops.os, "open", racing_open)
    assert ops.open_watched_upload(str(f), logging, "test") is None
    monkeypatch.undo()
    assert (f / "keep").read_text() == "someone else's"


# ---------------------------------------------------------------------------
# removal


def test_unlink_if_same(ops, dirs):
    f = dirs.src / "a"
    f.write_text("x")
    st = os.lstat(f)
    assert ops.unlink_if_same(str(f), st, logging, "test")
    assert not os.path.lexists(f)
    assert not ops.unlink_if_same(str(f), st, logging, "test")

    f.write_text("x")
    st = os.lstat(f)
    _swap(f, lambda p: p.write_text("replacement"))
    assert not ops.unlink_if_same(str(f), st, logging, "test")
    assert f.read_text() == "replacement"


def test_remove_destination_entry(ops, dirs):
    f = dirs.dst / "f"
    f.write_text("x")
    link = dirs.dst / "link"
    link.symlink_to(dirs.victim)
    d = dirs.dst / "d"
    d.mkdir()
    (d / "inner").symlink_to(dirs.victim)
    for p in (f, link, d, dirs.dst / "missing"):
        ops.remove_destination_entry(str(p))
    assert list(dirs.dst.iterdir()) == []
    assert dirs.victim.read_text() == "secret"


# ---------------------------------------------------------------------------
# naming


def test_candidate_names(ops):
    gen = ops.candidate_names("logs.tar.gz")
    assert [next(gen) for _ in range(3)] == ["logs.tar.gz", "logs.1.tar.gz", "logs.2.tar.gz"]
    gen = ops.candidate_names("capture")
    assert [next(gen) for _ in range(2)] == ["capture", "capture.1"]


# ---------------------------------------------------------------------------
# copy_descriptor


@pytest.fixture
def small_chunks(ops, monkeypatch):
    monkeypatch.setattr(ops, "KERNEL_COPY_CHUNK_BYTES", 1024 * 1024)
    monkeypatch.setattr(ops, "COPY_CHUNK_BYTES", 256 * 1024)


def _copy(ops, tmp_path, size=3 * 1024 * 1024 + 17):
    data = os.urandom(size)
    src = tmp_path / "copy-src"
    dst = tmp_path / "copy-dst"
    src.write_bytes(data)
    in_fd = os.open(src, os.O_RDONLY)
    out_fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        n = ops.copy_descriptor(in_fd, out_fd)
    finally:
        os.close(in_fd)
        os.close(out_fd)
    return n, data, dst.read_bytes()


def test_copy_default(ops, tmp_path, small_chunks):
    n, data, copied = _copy(ops, tmp_path)
    assert n == len(data) and copied == data


def test_copy_falls_back_to_sendfile(ops, tmp_path, monkeypatch, small_chunks):
    monkeypatch.setattr(ops.os, "copy_file_range", _raising(errno.EXDEV))
    n, data, copied = _copy(ops, tmp_path)
    assert n == len(data) and copied == data


def test_copy_falls_back_to_pread(ops, tmp_path, monkeypatch, small_chunks):
    monkeypatch.setattr(ops.os, "copy_file_range", _raising(errno.EXDEV))
    monkeypatch.setattr(ops.os, "sendfile", _raising(errno.EINVAL))
    n, data, copied = _copy(ops, tmp_path)
    assert n == len(data) and copied == data


def test_copy_continues_after_partial_kernel_copy(ops, tmp_path, monkeypatch, small_chunks):
    real = os.copy_file_range
    calls = {"n": 0}

    def flaky(*args):
        calls["n"] += 1
        if calls["n"] == 1:
            return real(*args)
        raise OSError(errno.EINVAL, os.strerror(errno.EINVAL))

    monkeypatch.setattr(ops.os, "copy_file_range", flaky)
    n, data, copied = _copy(ops, tmp_path)
    assert n == len(data) and copied == data


def test_copy_distrusts_early_eof(ops, tmp_path, monkeypatch, small_chunks):
    monkeypatch.setattr(ops.os, "copy_file_range", lambda *args: 0)
    n, data, copied = _copy(ops, tmp_path)
    assert n == len(data) and copied == data


def test_copy_does_not_mask_enospc(ops, tmp_path, monkeypatch):
    monkeypatch.setattr(ops.os, "copy_file_range", _raising(errno.ENOSPC))
    with pytest.raises(OSError):
        _copy(ops, tmp_path, 1024)


# ---------------------------------------------------------------------------
# place_from_descriptor


def _place(ops, path, dest, name=None):
    fd, st = _open(ops, path)
    try:
        return ops.place_from_descriptor(fd, st, str(path), str(dest), name or path.name, UID, GID), st
    finally:
        os.close(fd)


@pytest.fixture
def cross_device(ops, monkeypatch):
    monkeypatch.setattr(ops.os, "link", _raising(errno.EXDEV))


@pytest.fixture
def no_hard_links(ops, monkeypatch):
    monkeypatch.setattr(ops.os, "link", _raising(errno.EPERM))


def test_place_same_mount_hard_links(ops, dirs):
    f = dirs.src / "capture.pcap"
    f.write_bytes(b"data")
    target, st = _place(ops, f, dirs.dst)
    assert os.stat(target).st_ino == st.st_ino


def test_place_cross_device_copies(ops, dirs, cross_device):
    f = dirs.src / "logs.tar.gz"
    f.write_bytes(b"archive")
    os.chmod(f, 0o640)
    os.utime(f, (1000000000, 1000000000))
    target, st = _place(ops, f, dirs.dst)
    out = os.stat(target)
    assert out.st_ino != st.st_ino
    assert Path(target).read_bytes() == b"archive"
    assert (out.st_uid, out.st_gid) == (UID, GID)
    assert stat.S_IMODE(out.st_mode) == 0o640
    assert int(out.st_mtime) == 1000000000


def test_place_never_replaces(ops, dirs, cross_device):
    (dirs.dst / "logs.tar.gz").write_bytes(b"first")
    f = dirs.src / "logs.tar.gz"
    f.write_bytes(b"second")
    target, _ = _place(ops, f, dirs.dst)
    assert Path(target).name == "logs.1.tar.gz"
    assert (dirs.dst / "logs.tar.gz").read_bytes() == b"first"


def test_place_does_not_write_through_planted_symlink(ops, dirs, cross_device):
    (dirs.dst / "plant.gz").symlink_to(dirs.victim)
    f = dirs.src / "plant.gz"
    f.write_bytes(b"upload")
    target, _ = _place(ops, f, dirs.dst)
    assert Path(target).name == "plant.1.gz"
    assert dirs.victim.read_text() == "secret"


def test_place_link_captures_swapped_symlink(ops, dirs, monkeypatch):
    f = dirs.src / "capture.pcap"
    f.write_bytes(b"real upload")
    fd, st = _open(ops, f)
    _swap(f, lambda p: p.symlink_to(dirs.victim))
    try:
        target = ops.place_from_descriptor(fd, st, str(f), str(dirs.dst), f.name, UID, GID)
    finally:
        os.close(fd)
    assert not Path(target).is_symlink()
    assert Path(target).read_bytes() == b"real upload"
    assert [p.name for p in dirs.dst.iterdir()] == ["capture.pcap"]


def test_place_rename_fallback_keeps_inode(ops, dirs, no_hard_links):
    f = dirs.src / "capture.pcap"
    f.write_bytes(b"data")
    target, st = _place(ops, f, dirs.dst)
    assert os.stat(target).st_ino == st.st_ino
    assert not os.path.lexists(f)


def test_place_rename_fallback_skips_taken_name(ops, dirs, no_hard_links):
    (dirs.dst / "capture.pcap").write_bytes(b"first")
    f = dirs.src / "capture.pcap"
    f.write_bytes(b"second")
    target, _ = _place(ops, f, dirs.dst)
    assert Path(target).name == "capture.1.pcap"
    assert (dirs.dst / "capture.pcap").read_bytes() == b"first"


def _swap_at_rename(ops, monkeypatch, path, make_replacement):
    real_rename = os.rename
    state = {"done": False}

    def rename(src, dst, *args, **kwargs):
        if not state["done"] and os.fspath(src) == str(path):
            state["done"] = True
            _swap(path, make_replacement)
        return real_rename(src, dst, *args, **kwargs)

    monkeypatch.setattr(ops.os, "rename", rename)


def test_place_rename_fallback_swap_to_symlink(ops, dirs, monkeypatch, no_hard_links):
    f = dirs.src / "capture.pcap"
    f.write_bytes(b"real upload")
    _swap_at_rename(ops, monkeypatch, f, lambda p: p.symlink_to(dirs.victim))
    target, _ = _place(ops, f, dirs.dst)
    assert not Path(target).is_symlink()
    assert Path(target).read_bytes() == b"real upload"
    assert dirs.victim.read_text() == "secret"


def test_place_rename_fallback_swap_to_directory(ops, dirs, monkeypatch, no_hard_links):
    f = dirs.src / "capture.pcap"
    f.write_bytes(b"real upload")

    def make_dir(p):
        p.mkdir()
        (p / "inner").symlink_to(dirs.victim)

    _swap_at_rename(ops, monkeypatch, f, make_dir)
    target, _ = _place(ops, f, dirs.dst)
    assert [p.name for p in dirs.dst.iterdir()] == ["capture.pcap"]
    assert Path(target).read_bytes() == b"real upload"
    assert dirs.victim.read_text() == "secret"


@requires_root
def test_place_never_chowns_through_link(ops, dirs, cross_device):
    f = dirs.src / "a.gz"
    f.write_bytes(b"x")
    fd, st = _open(ops, f)
    _swap(f, lambda p: p.symlink_to(dirs.victim))
    try:
        ops.place_from_descriptor(fd, st, str(f), str(dirs.dst), f.name, UID, GID)
    finally:
        os.close(fd)
    vs = os.stat(dirs.victim)
    assert (vs.st_uid, vs.st_gid) == (0, 0)
