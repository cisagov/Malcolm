"""Check subprocess lifetime during single-stream lzip extraction."""

import importlib.util
<<<<<<< HEAD
from pathlib import Path
=======
import os
from pathlib import Path
import shutil
>>>>>>> 5055a29bb02b848fc1d7383301cfab5c14c6d731
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]

<<<<<<< HEAD
=======
needs_lzip = pytest.mark.skipif(shutil.which("lzip") is None, reason="lzip binary not installed")


class _SubprocessShim:
    """Stands in for the extractor module's own subprocess reference.

    Only Popen is replaced; everything else falls through to the real module,
    so the global subprocess module (and anything else using it) is untouched.
    """

    def __init__(self, popen):
        self.Popen = popen

    def __getattr__(self, name):
        return getattr(subprocess, name)

>>>>>>> 5055a29bb02b848fc1d7383301cfab5c14c6d731

@pytest.fixture
def extractor(monkeypatch):
    pytest.importorskip("libarchive.extract")
    pytest.importorskip("magic")
    monkeypatch.syspath_prepend(str(ROOT / "scripts"))
    spec = importlib.util.spec_from_file_location("safe_extract_lzip_test", ROOT / "scripts/safe-extract.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def child_process(extractor, monkeypatch):
<<<<<<< HEAD
    """Substitute a real, controlled child for the external lzip executable."""
    processes = []
    real_popen = subprocess.Popen

    def install(source):
        def spawn(command, **kwargs):
            assert command[:3] == ["lzip", "-d", "-c"]
            proc = real_popen([sys.executable, "-c", source], **kwargs)
            processes.append(proc)
            return proc

        monkeypatch.setattr(extractor.subprocess, "Popen", spawn)
=======
    """Track the decoder child, optionally substituting a controlled Python child for lzip.

    install(source) runs `python -c source` in place of lzip; install() runs the real
    lzip command unchanged.
    """
    processes = []

    def install(source=None):
        def spawn(command, **kwargs):
            assert command[:3] == ["lzip", "-d", "-c"]
            argv = command if source is None else [sys.executable, "-c", source]
            proc = subprocess.Popen(argv, **kwargs)
            processes.append(proc)
            return proc

        monkeypatch.setattr(extractor, "subprocess", _SubprocessShim(spawn))
>>>>>>> 5055a29bb02b848fc1d7383301cfab5c14c6d731
        return processes

    yield install
    # Even a failing regression must not leave a real child behind.
    for proc in processes:
        if proc.poll() is None:
            proc.kill()
        proc.wait(timeout=5)
        proc.stdout.close()


def assert_reaped(processes):
    assert len(processes) == 1
    proc = processes[0]
    assert proc.returncode is not None
    assert proc.stdout.closed


def test_size_limit_reaps_child(extractor, child_process, tmp_path, monkeypatch):
    monkeypatch.setattr(extractor, "ARCHIVE_EXTRACT_MAX_TOTAL_BYTES", 10)
    processes = child_process("import sys; sys.stdout.buffer.write(b'x' * 32); sys.exit(0)")
    dest = tmp_path / "out"
    dest.mkdir()

    with pytest.raises(extractor.ArchiveBombError):
        extractor._extract_lzip(str(tmp_path / "sample.lz"), str(dest))

    assert_reaped(processes)


def test_output_error_reaps_child(extractor, child_process, tmp_path):
    processes = child_process("import time; time.sleep(30)")
    dest = tmp_path / "out"
    dest.mkdir()
    (dest / "sample").mkdir()

    with pytest.raises(IsADirectoryError):
        extractor._extract_lzip(str(tmp_path / "sample.lz"), str(dest))

    assert_reaped(processes)


def test_success_reaps_child(extractor, child_process, tmp_path):
    processes = child_process("import sys; sys.stdout.buffer.write(b'contents')")
    dest = tmp_path / "out"
    dest.mkdir()

    extractor._extract_lzip(str(tmp_path / "sample.lz"), str(dest))

    assert (dest / "sample").read_bytes() == b"contents"
    assert_reaped(processes)


def test_decoder_failure_reaps_child(extractor, child_process, tmp_path):
    processes = child_process("import sys; sys.exit(7)")
    dest = tmp_path / "out"
    dest.mkdir()

    with pytest.raises(subprocess.CalledProcessError) as error:
        extractor._extract_lzip(str(tmp_path / "sample.lz"), str(dest))

    assert error.value.returncode == 7
    assert_reaped(processes)
<<<<<<< HEAD
=======


def _lzip_file(path, data):
    """Write data to path and compress it with the real lzip, returning the .lz path."""
    path.write_bytes(data)
    subprocess.run(["lzip", "-f", str(path)], check=True)
    return path.with_name(path.name + ".lz")


@needs_lzip
def test_real_lzip_round_trip(extractor, child_process, tmp_path):
    payload = os.urandom(256 * 1024)
    archive = _lzip_file(tmp_path / "sample", payload)
    processes = child_process()
    dest = tmp_path / "out"
    dest.mkdir()

    extractor._extract_lzip(str(archive), str(dest))

    assert (dest / "sample").read_bytes() == payload
    assert_reaped(processes)
    assert processes[0].returncode == 0


@needs_lzip
def test_real_lzip_size_limit_reaps_child(extractor, child_process, tmp_path, monkeypatch):
    monkeypatch.setattr(extractor, "ARCHIVE_EXTRACT_MAX_TOTAL_BYTES", 1024 * 1024)
    # 16 MiB of zeros compresses to a few KB; lzip will still be writing when the limit trips
    archive = _lzip_file(tmp_path / "sample", bytes(16 * 1024 * 1024))
    processes = child_process()
    dest = tmp_path / "out"
    dest.mkdir()

    with pytest.raises(extractor.ArchiveBombError):
        extractor._extract_lzip(str(archive), str(dest))

    assert_reaped(processes)


@needs_lzip
def test_real_lzip_corrupt_input(extractor, child_process, tmp_path):
    archive = tmp_path / "sample.lz"
    archive.write_bytes(b"this is not an lzip member")
    processes = child_process()
    dest = tmp_path / "out"
    dest.mkdir()

    with pytest.raises(subprocess.CalledProcessError) as error:
        extractor._extract_lzip(str(archive), str(dest))

    assert error.value.returncode != 0
    assert_reaped(processes)
>>>>>>> 5055a29bb02b848fc1d7383301cfab5c14c6d731
