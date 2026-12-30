# -*- coding: utf-8 -*-

# Copyright (c) 2026 Battelle Energy Alliance, LLC.  All rights reserved.

"""
Regression tests for file_processor() in
pcap-monitor/scripts/watch-pcap-uploads-folder.py.

The watcher runs as root on entries in the PCAP upload directory, which the
upload service (including SFTP) can write to and create symlinks in. These
tests check that an upload is placed in its destination from the descriptor
the watcher checked, never by name, so an entry swapped for a symlink after
the checks is not carried into the PCAP or Zeek upload directories. In
production the Zeek destination is on a different mount, where a move by name
recreates a symlink at the destination; the tests force that cross-device path
by making the hard link fail with EXDEV. On the same mount the upload's entry
is hard-linked and then checked, so the swap tests also run without that.

magic, malcolm_utils and watch_common are replaced with stubs so the script
can be loaded without the pcap-monitor image. pcap_utils and upload_file_ops
are loaded from shared/bin; the helpers themselves are unit-tested in
test_upload_file_ops.py, and these tests cover how the watcher uses them. Checks that need to chown to another user are skipped unless run
as root. Linux only (O_NOFOLLOW, mkfifo, /proc/self/fd).
"""

import errno
import gzip
import importlib.util
import logging
import os
import stat
import struct
import sys
import threading
import types
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "pcap-monitor" / "scripts" / "watch-pcap-uploads-folder.py"
PCAP_UTILS = REPO / "shared" / "bin" / "pcap_utils.py"
UPLOAD_FILE_OPS = REPO / "shared" / "bin" / "upload_file_ops.py"

IS_ROOT = os.geteuid() == 0
UID, GID = (1234, 2345) if IS_ROOT else (os.geteuid(), os.getegid())

PCAP_MAGIC = (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4")


def _classify(buf, mime):
    if buf[:4] in PCAP_MAGIC:
        return "application/vnd.tcpdump.pcap" if mime else "pcap capture file, microsecond ts"
    if buf[:2] == b"\x1f\x8b":
        return "application/gzip" if mime else "gzip compressed data"
    return "text/plain" if mime else "ASCII text"


def _stub_modules():
    magic = types.ModuleType("magic")
    magic.from_buffer = lambda buf, mime=False: _classify(buf, mime)
    magic.from_descriptor = lambda fd, mime=False: _classify(os.pread(fd, 1048576, 0), mime)

    utils = types.ModuleType("malcolm_utils")
    utils.sizeof_fmt = lambda n, *a, **k: f"{n}B"
    utils.str2bool = lambda v: v
    utils.remove_suffix = lambda s, x: s[: -len(x)] if x and s.endswith(x) else s
    utils.set_logging = lambda *a, **k: 0
    utils.get_verbosity_env_var_count = lambda n: 0

    watch = types.ModuleType("watch_common")
    watch.ASSUME_CLOSED_SEC_DEFAULT = 10
    watch.WatchAndProcessDirectory = lambda *a, **k: None

    loaded = {}
    for name, path in (("pcap_utils", PCAP_UTILS), ("upload_file_ops", UPLOAD_FILE_OPS)):
        spec = importlib.util.spec_from_file_location(name, path)
        loaded[name] = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(loaded[name])

    return {"magic": magic, "malcolm_utils": utils, "watch_common": watch, **loaded}


@pytest.fixture
def watcher(monkeypatch):
    for name, mod in _stub_modules().items():
        monkeypatch.setitem(sys.modules, name, mod)
    spec = importlib.util.spec_from_file_location("pcap_monitor_upload_watcher", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    monkeypatch.setattr(mod.time, "sleep", lambda s: None)
    return mod


@pytest.fixture
def dirs(tmp_path):
    ns = types.SimpleNamespace(
        root=tmp_path,
        upload=tmp_path / "pcap" / "upload",
        pcap=tmp_path / "pcap" / "processed",
        zeek=tmp_path / "zeek" / "upload",
        victim=tmp_path / "victim",
    )
    for d in (ns.upload, ns.pcap, ns.zeek):
        d.mkdir(parents=True)
    ns.victim.write_text("secret")
    if IS_ROOT:
        os.chown(ns.victim, 0, 0)
    return ns


@pytest.fixture
def cross_device(watcher, monkeypatch):
    """Make hard links fail with EXDEV, as they do for the Zeek destination."""

    def link(src, dst, *args, **kwargs):
        raise OSError(errno.EXDEV, os.strerror(errno.EXDEV), src, None, dst)

    monkeypatch.setattr(watcher.os, "link", link)


def _process(watcher, path, dirs):
    watcher.file_processor(
        str(path),
        uid=UID,
        gid=GID,
        destination=str(dirs.pcap),
        zeek=str(dirs.zeek),
        minBytes=24,
        maxBytes=1024 * 1024 * 1024,
        logger=logging,
    )


def _pcap_bytes(payload=b"packet data"):
    header = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    return header + payload


def _write_pcap(path, payload=b"packet data"):
    path.write_bytes(_pcap_bytes(payload))
    return path


def _write_gz(path, data=b"zeek log archive contents" * 4):
    with gzip.open(path, "wb") as f:
        f.write(data)
    return path


def _swap_for_symlink(path, target):
    tmp = path.with_name(path.name + ".swap")
    os.symlink(target, tmp)
    os.replace(tmp, path)


def _no_symlinks(directory):
    return not any(p.is_symlink() for p in directory.iterdir())


def _owner(path):
    st = os.stat(path)
    return (st.st_uid, st.st_gid)


# ---------------------------------------------------------------------------
# normal processing


def test_pcap_placed_by_hard_link(watcher, dirs):
    src = _write_pcap(dirs.upload / "capture.pcap")
    ino = os.stat(src).st_ino
    _process(watcher, src, dirs)
    target = dirs.pcap / "capture.pcap"
    assert not os.path.lexists(src)
    assert target.read_bytes() == _pcap_bytes()
    st = os.stat(target)
    assert st.st_ino == ino and st.st_nlink == 1
    assert (st.st_uid, st.st_gid) == (UID, GID)


def test_zeek_archive_copied_across_devices(watcher, dirs, cross_device):
    src = _write_gz(dirs.upload / "logs.tar.gz")
    os.chmod(src, 0o640)
    os.utime(src, (1000000000, 1000000000))
    original = src.read_bytes()
    _process(watcher, src, dirs)
    target = dirs.zeek / "logs.tar.gz"
    assert not os.path.lexists(src)
    assert target.read_bytes() == original
    st = os.stat(target)
    assert (st.st_uid, st.st_gid) == (UID, GID)
    assert stat.S_IMODE(st.st_mode) == 0o640
    assert int(st.st_mtime) == 1000000000


def test_name_collision_does_not_replace(watcher, dirs):
    _process(watcher, _write_pcap(dirs.upload / "capture.pcap", b"first"), dirs)
    _process(watcher, _write_pcap(dirs.upload / "capture.pcap", b"second"), dirs)
    assert (dirs.pcap / "capture.pcap").read_bytes() == _pcap_bytes(b"first")
    assert (dirs.pcap / "capture.1.pcap").read_bytes() == _pcap_bytes(b"second")


def test_compressed_pcap_is_decompressed(watcher, dirs):
    src = dirs.upload / "capture.pcap.gz"
    with gzip.open(src, "wb") as f:
        f.write(_pcap_bytes(b"compressed packets"))
    _process(watcher, src, dirs)
    assert (dirs.pcap / "capture.pcap").read_bytes() == _pcap_bytes(b"compressed packets")
    assert not os.path.lexists(src)
    assert list(dirs.upload.iterdir()) == []


def test_unsupported_type_is_deleted(watcher, dirs):
    src = dirs.upload / "notes.txt"
    src.write_text("not a pcap, not an archive, but long enough")
    _process(watcher, src, dirs)
    assert not os.path.lexists(src)
    assert list(dirs.pcap.iterdir()) == [] and list(dirs.zeek.iterdir()) == []


def test_undersized_upload_is_deleted(watcher, dirs):
    src = dirs.upload / "tiny.pcap"
    src.write_bytes(b"\xd4\xc3\xb2\xa1")
    _process(watcher, src, dirs)
    assert not os.path.lexists(src)


# ---------------------------------------------------------------------------
# non-regular entries


def test_symlink_upload_is_removed(watcher, dirs):
    link = dirs.upload / "evil.tar.gz"
    link.symlink_to(dirs.victim)
    _process(watcher, link, dirs)
    assert not os.path.lexists(link)
    assert dirs.victim.read_text() == "secret"
    assert list(dirs.zeek.iterdir()) == []
    if IS_ROOT:
        assert _owner(dirs.victim) == (0, 0)


def test_fifo_is_removed_without_blocking(watcher, dirs):
    fifo = dirs.upload / "pipe.pcap"
    os.mkfifo(fifo)
    worker = threading.Thread(target=_process, args=(watcher, fifo, dirs), daemon=True)
    worker.start()
    worker.join(5)
    assert not worker.is_alive(), "file_processor blocked on a fifo"
    assert not os.path.lexists(fifo)


# ---------------------------------------------------------------------------
# entries swapped after the identity check (GHSA-284w-g3gp-w24w)


def _swap_after_checks(watcher, monkeypatch, path, target):
    """Swap the upload for a symlink at the first type decision, after same_directory_entry()."""
    real = watcher.is_pcap_upload
    state = {"done": False}

    def swapping(*args, **kwargs):
        if not state["done"]:
            state["done"] = True
            _swap_for_symlink(path, target)
        return real(*args, **kwargs)

    monkeypatch.setattr(watcher, "is_pcap_upload", swapping)


def test_swap_before_zeek_move_across_devices(watcher, dirs, monkeypatch, cross_device):
    src = _write_gz(dirs.upload / "logs.tar.gz")
    original = src.read_bytes()
    _swap_after_checks(watcher, monkeypatch, src, dirs.victim)
    _process(watcher, src, dirs)
    target = dirs.zeek / "logs.tar.gz"
    assert _no_symlinks(dirs.zeek), "a symlink was carried into the zeek upload directory"
    assert target.read_bytes() == original
    assert dirs.victim.read_text() == "secret"
    # the swapped-in link is left for the next event to remove, not deleted as if it were the upload
    assert src.is_symlink()


def test_swap_before_zeek_move_same_device(watcher, dirs, monkeypatch):
    src = _write_gz(dirs.upload / "logs.tar.gz")
    original = src.read_bytes()
    _swap_after_checks(watcher, monkeypatch, src, dirs.victim)
    _process(watcher, src, dirs)
    assert _no_symlinks(dirs.zeek)
    assert (dirs.zeek / "logs.tar.gz").read_bytes() == original


def test_swap_before_pcap_move(watcher, dirs, monkeypatch):
    src = _write_pcap(dirs.upload / "capture.pcap")
    _swap_after_checks(watcher, monkeypatch, src, dirs.victim)
    _process(watcher, src, dirs)
    assert _no_symlinks(dirs.pcap), "a symlink was carried into the processed PCAP directory"
    assert (dirs.pcap / "capture.pcap").read_bytes() == _pcap_bytes()


def test_swap_of_decompression_temp_file(watcher, dirs, monkeypatch):
    # GHSA-5mxp-67p8-8462: the decompressed temp file sits in the upload directory
    src = dirs.upload / "capture.pcap.gz"
    with gzip.open(src, "wb") as f:
        f.write(_pcap_bytes(b"compressed packets"))
    real_place = watcher.upload_file_ops.place_from_descriptor

    def swapping_place(fd, st, source_path, destination, basename, uid, gid):
        for entry in dirs.upload.iterdir():
            if entry.name.startswith(".pcap-decompress-"):
                _swap_for_symlink(entry, dirs.victim)
        return real_place(fd, st, source_path, destination, basename, uid, gid)

    monkeypatch.setattr(watcher.upload_file_ops, "place_from_descriptor", swapping_place)
    _process(watcher, src, dirs)
    assert _no_symlinks(dirs.pcap)
    assert (dirs.pcap / "capture.pcap").read_bytes() == _pcap_bytes(b"compressed packets")
    assert dirs.victim.read_text() == "secret"


def test_planted_destination_symlink_not_written_through(watcher, dirs, cross_device):
    (dirs.zeek / "plant.tar.gz").symlink_to(dirs.victim)
    _process(watcher, _write_gz(dirs.upload / "plant.tar.gz"), dirs)
    assert dirs.victim.read_text() == "secret"
    assert (dirs.zeek / "plant.1.tar.gz").is_file()
