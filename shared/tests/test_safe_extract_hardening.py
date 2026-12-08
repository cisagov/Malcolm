"""Unsafe archive entries must be refused before anything lands outside the destination."""

import io
import os
from pathlib import Path
import stat
import subprocess
import sys
import tarfile
import zipfile

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / 'scripts' / 'safe-extract.py'


def extract(archive, destination, **environment):
    return subprocess.run(
        [sys.executable, str(SCRIPT), str(archive), str(destination)],
        env={**os.environ, **environment},
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )


def file_entry(name, data=b'x'):
    return ('file', name, data)


def dir_entry(name):
    return ('dir', name, None)


def symlink_entry(name, target):
    return ('symlink', name, target)


def hardlink_entry(name, target):
    return ('hardlink', name, target)


def special_entry(name, tar_type):
    return ('special', name, tar_type)


def write_tar(path, entries):
    """Write a .tar.gz from (kind, name, payload) tuples, without any of tarfile's own safety filtering."""
    with tarfile.open(path, 'w:gz') as output:
        for kind, name, payload in entries:
            info = tarfile.TarInfo(name)
            data = None
            if kind == 'file':
                info.size = len(payload)
                data = io.BytesIO(payload)
            elif kind == 'dir':
                info.type = tarfile.DIRTYPE
                info.mode = 0o755
            elif kind == 'symlink':
                info.type = tarfile.SYMTYPE
                info.linkname = payload
            elif kind == 'hardlink':
                info.type = tarfile.LNKTYPE
                info.linkname = payload
            elif kind == 'special':
                info.type = payload
            output.addfile(info, data)
    return path


@pytest.fixture
def layout(tmp_path):
    """A destination path that doesn't exist yet, next to an 'outside' directory holding a sentinel.

    Every malicious archive aims at 'outside', so a test can confirm nothing there changed.
    """
    outside = tmp_path / 'outside'
    outside.mkdir()
    (outside / 'sentinel.txt').write_bytes(b'untouched')
    return tmp_path / 'extracted', outside


def snapshot(directory):
    return sorted((p.relative_to(directory), p.lstat().st_mode, p.lstat().st_size) for p in directory.rglob('*'))


def assert_refused(result, destination, outside, before, message):
    assert result.returncode != 0
    assert 'UnsafeArchiveError' in result.stderr, result.stderr
    assert message in result.stderr, result.stderr
    assert not destination.exists()
    assert snapshot(outside) == before


# each case gets (outside_dir) and returns the archive entries, so absolute paths can point at it
MALICIOUS_TAR_CASES = {
    'absolute-path': (lambda o: [file_entry(str(o / 'abs.txt'))], 'absolute or empty path'),
    'dotdot-path': (lambda o: [file_entry('../outside/evil.txt')], 'resolves outside dest'),
    'dotdot-nested': (lambda o: [dir_entry('a'), file_entry('a/../../outside/evil.txt')], 'resolves outside dest'),
    'dotdot-directory': (lambda o: [dir_entry('../outside/evil-dir')], 'resolves outside dest'),
    'symlink-absolute': (lambda o: [symlink_entry('link', str(o))], 'absolute or empty link target'),
    'symlink-dotdot': (lambda o: [symlink_entry('link', '../outside')], 'link target resolves outside dest'),
    'symlink-deep-dotdot': (
        lambda o: [dir_entry('a'), dir_entry('a/b'), symlink_entry('a/b/link', '../../../outside')],
        'link target resolves outside dest',
    ),
    # each link is fine checked lexically on its own; only per-entry realpath catches the second
    'symlink-chained': (
        lambda o: [dir_entry('d'), symlink_entry('d/up', '..'), symlink_entry('d/up/up2', '../outside')],
        'link target resolves outside dest',
    ),
    'write-through-symlink': (
        lambda o: [symlink_entry('self', '.'), file_entry('self/../outside/evil.txt')],
        'resolves outside dest',
    ),
    'hardlink-absolute': (lambda o: [hardlink_entry('link', str(o / 'sentinel.txt'))], 'absolute or empty link target'),
    'hardlink-dotdot': (lambda o: [hardlink_entry('link', '../outside/sentinel.txt')], 'link target resolves outside dest'),
    'fifo': (lambda o: [special_entry('pipe', tarfile.FIFOTYPE)], 'device node, FIFO, or socket'),
    'char-device': (lambda o: [special_entry('null', tarfile.CHRTYPE)], 'device node, FIFO, or socket'),
    'block-device': (lambda o: [special_entry('disk', tarfile.BLKTYPE)], 'device node, FIFO, or socket'),
}


@pytest.mark.parametrize('case', sorted(MALICIOUS_TAR_CASES))
def test_malicious_tar_is_refused(tmp_path, layout, case):
    destination, outside = layout
    entries, message = MALICIOUS_TAR_CASES[case]
    archive = write_tar(tmp_path / 'bad.tar.gz', entries(outside))
    before = snapshot(outside)

    result = extract(archive, destination)

    assert_refused(result, destination, outside, before, message)


def test_unsafe_entry_after_good_entries_removes_everything(tmp_path, layout):
    destination, outside = layout
    archive = write_tar(
        tmp_path / 'bad.tar.gz',
        [
            dir_entry('logs'),
            file_entry('logs/conn.log', b'conn\n'),
            file_entry('logs/dns.log', b'dns\n'),
            symlink_entry('logs/escape', '../../outside'),
        ],
    )
    before = snapshot(outside)

    result = extract(archive, destination)

    assert_refused(result, destination, outside, before, 'link target resolves outside dest')


def test_zip_traversal_is_refused(tmp_path, layout):
    destination, outside = layout
    archive = tmp_path / 'bad.zip'
    with zipfile.ZipFile(archive, 'w') as output:
        output.writestr('ok.log', b'fine\n')
        output.writestr('../outside/evil.txt', b'evil\n')
    before = snapshot(outside)

    result = extract(archive, destination)

    assert_refused(result, destination, outside, before, 'resolves outside dest')


def test_zip_symlink_is_refused(tmp_path, layout):
    destination, outside = layout
    archive = tmp_path / 'bad.zip'
    with zipfile.ZipFile(archive, 'w') as output:
        info = zipfile.ZipInfo('link')
        info.create_system = 3  # unix, so the mode in external_attr is honored
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        output.writestr(info, str(outside))
    before = snapshot(outside)

    result = extract(archive, destination)

    assert_refused(result, destination, outside, before, 'absolute or empty link target')


def test_links_inside_destination_extract(tmp_path):
    archive = write_tar(
        tmp_path / 'good.tar.gz',
        [
            dir_entry('top'),
            file_entry('top/data.txt', b'payload\n'),
            dir_entry('top/sub'),
            symlink_entry('top/sibling', 'data.txt'),
            symlink_entry('top/sub/up', '../data.txt'),
            symlink_entry('top/sub/dir-link', '..'),
            symlink_entry('self', '.'),
            hardlink_entry('top/sub/hard.txt', 'top/data.txt'),
        ],
    )
    destination = tmp_path / 'extracted'

    result = extract(archive, destination)

    assert result.returncode == 0, result.stderr
    top = destination / 'top'
    assert (top / 'data.txt').read_bytes() == b'payload\n'
    assert os.readlink(top / 'sibling') == 'data.txt'
    assert os.readlink(top / 'sub' / 'up') == '../data.txt'
    assert (top / 'sub' / 'up').read_bytes() == b'payload\n'
    assert os.readlink(top / 'sub' / 'dir-link') == '..'
    assert os.readlink(destination / 'self') == '.'
    assert (top / 'sub' / 'hard.txt').stat().st_ino == (top / 'data.txt').stat().st_ino


@pytest.mark.parametrize(
    'variable,limit,entries',
    [
        ('SAFE_EXTRACT_MAX_ENTRIES', '3', [file_entry(f'{n}.log') for n in range(5)]),
        ('SAFE_EXTRACT_MAX_DEPTH', '2', [file_entry('a/b/c/d.log')]),
        ('SAFE_EXTRACT_MAX_BYTES', '100', [file_entry('big.log', b'x' * 1000)]),
    ],
    ids=['entries', 'depth', 'bytes'],
)
def test_libarchive_limits_clean_up(tmp_path, variable, limit, entries):
    archive = write_tar(tmp_path / 'bomb.tar.gz', entries)
    destination = tmp_path / 'extracted'

    result = extract(archive, destination, **{variable: limit})

    assert result.returncode != 0
    assert 'ArchiveBombError' in result.stderr, result.stderr
    assert not destination.exists()


@pytest.mark.parametrize(
    'variable,limit,entries',
    [
        ('SAFE_EXTRACT_MAX_ENTRIES', '3', [file_entry(f'{n}.log') for n in range(3)]),
        ('SAFE_EXTRACT_MAX_DEPTH', '2', [file_entry('a/b/c.log')]),
        ('SAFE_EXTRACT_MAX_BYTES', '1000', [file_entry('big.log', b'x' * 1000)]),
    ],
    ids=['entries', 'depth', 'bytes'],
)
def test_libarchive_limits_allow_exact_limit(tmp_path, variable, limit, entries):
    archive = write_tar(tmp_path / 'ok.tar.gz', entries)
    destination = tmp_path / 'extracted'

    result = extract(archive, destination, **{variable: limit})

    assert result.returncode == 0, result.stderr
    assert destination.is_dir()


@pytest.mark.parametrize('arguments', [[], ['only-one'], ['a', 'b', 'c']])
def test_wrong_argument_count_prints_usage(tmp_path, arguments):
    result = subprocess.run(
        [sys.executable, str(SCRIPT), *arguments],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert result.returncode == 1
    assert 'Usage' in result.stderr
