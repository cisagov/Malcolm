#!/usr/bin/env python3
# safe_extract.py - extract archive to dest with path traversal protection
# usage: safe-extract.py <archive> <destdir>
import sys
import os
import contextlib
import gzip
import bz2
import lzma
import libarchive.extract
import libarchive.read
import re
import shutil
import subprocess

# python-magic is only needed to identify archives that don't have a compressed tarball
# extension (see safe_extract), so it isn't required to extract those
try:
    import magic
except ImportError:
    magic = None

try:
    from compression import zstd as _zstd
except ImportError:
    _zstd = None

ARCHIVE_EXTRACT_FLAGS = (
    libarchive.extract.EXTRACT_SECURE_NODOTDOT
    | libarchive.extract.EXTRACT_SECURE_NOABSOLUTEPATHS
    | libarchive.extract.EXTRACT_SECURE_SYMLINKS
)

# Archive bomb limits — override via environment variables
ARCHIVE_EXTRACT_MAX_ENTRIES = int(os.environ.get('SAFE_EXTRACT_MAX_ENTRIES', 5000))
ARCHIVE_EXTRACT_MAX_DEPTH = int(os.environ.get('SAFE_EXTRACT_MAX_DEPTH', 20))
ARCHIVE_EXTRACT_MAX_TOTAL_BYTES = int(os.environ.get('SAFE_EXTRACT_MAX_BYTES', 4 * 1024**3))

# Raw single-stream compression formats: no container, no member paths.
# Decompress to a single output file via stdlib.
ARCHIVE_RAW_STREAM_MIMES = {
    'application/gzip': gzip.open,
    'application/x-gzip': gzip.open,
    'application/x-bzip2': bz2.open,
    'application/x-xz': lzma.open,
    'application/x-lzma': lzma.open,
}
if _zstd:
    ARCHIVE_RAW_STREAM_MIMES['application/zstd'] = _zstd.open
    ARCHIVE_RAW_STREAM_MIMES['application/x-zstd'] = _zstd.open

TAR_COMPRESSED_EXTS = re.compile(
    r'\.(tgz|tbz2?|txz|tlz|tzst|tar\.(gz|bz2|xz|lz|lzma|zst))$',
    flags=re.IGNORECASE,
)


class UnsafeArchiveError(Exception):
    """Raised when an archive entry would extract outside dest or is otherwise unsafe
    (absolute or empty paths, links pointing outside dest, device nodes, FIFOs, sockets)."""

    pass


class ArchiveBombError(UnsafeArchiveError):
    """Raised when an archive exceeds configured extraction limits."""

    pass


@contextlib.contextmanager
def _pushd(directory):
    prev_dir = os.getcwd()
    os.chdir(directory)
    try:
        yield
    finally:
        os.chdir(prev_dir)


def _is_within(path, root):
    # both arguments must already be resolved with os.path.realpath
    try:
        return os.path.commonpath([path, root]) == root
    except ValueError:
        return False


def _validate_libarchive_entry(entry, pathname, real_dest):
    """Check that a single archive entry extracts safely under real_dest.

    This must be called immediately before the entry is extracted (not in a pre-pass over
    the whole archive), so that symlinks created by earlier entries already exist on disk
    and are followed by realpath(). Validating every entry up front resolves those paths
    lexically and can be bypassed with chained relative symlinks.

    libarchive's EXTRACT_SECURE_* flags keep entries from being written outside dest, but they
    don't stop a symlink pointing outside dest from being created, and they don't stop device
    nodes or FIFOs from being created when running as root. Those are checked here, along with
    the path checks the flags already do, so safety doesn't hinge on libarchive's behavior alone.

    Raises UnsafeArchiveError if the entry is unsafe."""
    if (not pathname) or os.path.isabs(pathname) or pathname.startswith(('/', '\\')):
        raise UnsafeArchiveError(f"entry has an absolute or empty path: {pathname!r}")

    if entry.isblk or entry.ischr or entry.isfifo or entry.issock:
        raise UnsafeArchiveError(f"entry is a device node, FIFO, or socket: {pathname!r}")

    target = os.path.realpath(os.path.join(real_dest, pathname))
    if not _is_within(target, real_dest):
        raise UnsafeArchiveError(f"directory traversal detected: {pathname!r} resolves outside dest")

    if entry.issym or entry.islnk:
        linkpath = getattr(entry, 'linkpath', None) or getattr(entry, 'linkname', None) or ''
        if (not linkpath) or os.path.isabs(linkpath) or linkpath.startswith(('/', '\\')):
            raise UnsafeArchiveError(f"entry has an absolute or empty link target: {pathname!r} -> {linkpath!r}")
        # symlink targets are relative to the directory containing the link,
        # hardlink targets are relative to the archive root
        link_base = os.path.dirname(pathname) if entry.issym else ''
        link_target = os.path.realpath(os.path.join(real_dest, link_base, linkpath))
        if not _is_within(link_target, real_dest):
            raise UnsafeArchiveError(f"link target resolves outside dest: {pathname!r} -> {linkpath!r}")

    return target


def _strip_compression_ext(path):
    return (
        re.sub(
            r'\.(gz|bz2|xz|lz|lzma|zst)$',
            '',
            os.path.basename(path),
            flags=re.IGNORECASE,
        )
        or 'decompressed'
    )


def _extract_raw_stream(archive, dest, archive_mime=None):
    open_fn = ARCHIVE_RAW_STREAM_MIMES[archive_mime if archive_mime else magic.from_file(archive, mime=True)]
    outname = _strip_compression_ext(archive)
    outpath = os.path.join(dest, outname)
    total_bytes = 0
    with open_fn(archive, 'rb') as src, open(outpath, 'wb') as dst:
        while chunk := src.read(65536):
            total_bytes += len(chunk)
            if total_bytes > ARCHIVE_EXTRACT_MAX_TOTAL_BYTES:
                raise ArchiveBombError(
                    f"archive exceeds size limit ({ARCHIVE_EXTRACT_MAX_TOTAL_BYTES} bytes) "
                    f"during decompression of {os.path.basename(archive)!r}"
                )
            dst.write(chunk)


def _extract_lzip(archive, dest):
    outname = _strip_compression_ext(archive)
    outpath = os.path.join(dest, outname)
    total_bytes = 0
    with subprocess.Popen(['lzip', '-d', '-c', archive], stdout=subprocess.PIPE) as proc:
        try:
            with open(outpath, 'wb') as dst:
                while chunk := proc.stdout.read(65536):
                    total_bytes += len(chunk)
                    if total_bytes > ARCHIVE_EXTRACT_MAX_TOTAL_BYTES:
                        raise ArchiveBombError(
                            f"archive exceeds size limit ({ARCHIVE_EXTRACT_MAX_TOTAL_BYTES} bytes) "
                            f"during decompression of {os.path.basename(archive)!r}"
                        )
                    dst.write(chunk)
            if proc.wait() != 0:
                raise subprocess.CalledProcessError(proc.returncode, 'lzip')
        except BaseException:
            # kill() is a no-op if the child has already exited and been reaped
            proc.kill()
            raise


def _extract_libarchive(archive, dest):
    """Extract an archive using libarchive with security flags.
    Iterates entries manually to skip directory entries that some
    formats (e.g. RAR) mark in a way that confuses extract_file.
    Enforces limits on entry count, nesting depth, and total
    uncompressed bytes to prevent archive bomb DoS.
    Validates each entry (see _validate_libarchive_entry) right before
    extracting it."""
    count = 0
    total_bytes = 0
    real_source = os.path.realpath(archive)
    real_dest = os.path.realpath(dest)

    with _pushd(dest):
        with libarchive.read.file_reader(real_source) as a:
            for entry in a:
                pathname = entry.pathname or ''
                count += 1
                total_bytes += getattr(entry, 'size', 0) or 0
                depth = pathname.rstrip('/').count('/')

                if count > ARCHIVE_EXTRACT_MAX_ENTRIES:
                    raise ArchiveBombError(
                        f"archive exceeds entry limit ({ARCHIVE_EXTRACT_MAX_ENTRIES}): "
                        f"stopped at entry {count} ({pathname!r})"
                    )
                if depth > ARCHIVE_EXTRACT_MAX_DEPTH:
                    raise ArchiveBombError(
                        f"archive exceeds depth limit ({ARCHIVE_EXTRACT_MAX_DEPTH}): {pathname!r} is {depth} levels deep"
                    )
                if total_bytes > ARCHIVE_EXTRACT_MAX_TOTAL_BYTES:
                    raise ArchiveBombError(
                        f"archive exceeds size limit ({ARCHIVE_EXTRACT_MAX_TOTAL_BYTES} bytes): "
                        f"stopped at entry {count} ({pathname!r})"
                    )

                target = _validate_libarchive_entry(entry, pathname, real_dest)

                if entry.isdir:
                    # create from the validated resolved path; os.makedirs with a raw
                    # entry.pathname wouldn't get the protection ARCHIVE_EXTRACT_FLAGS gives
                    os.makedirs(target, exist_ok=True)
                    continue

                libarchive.extract.extract_entries([entry], flags=ARCHIVE_EXTRACT_FLAGS)


def safe_extract(archive, dest):
    os.makedirs(dest, exist_ok=False)
    try:
        if TAR_COMPRESSED_EXTS.search(archive):
            _extract_libarchive(archive, dest)
        else:
            if magic is None:
                raise RuntimeError(
                    f"python-magic is required to identify {os.path.basename(archive)!r} "
                    "(only compressed tarballs with a recognized extension can be extracted without it)"
                )
            file_mime_type = magic.from_file(archive, mime=True)
            if file_mime_type in ARCHIVE_RAW_STREAM_MIMES:
                _extract_raw_stream(archive, dest, file_mime_type)
            elif file_mime_type == 'application/x-lzip':
                _extract_lzip(archive, dest)
            else:
                _extract_libarchive(archive, dest)
    except Exception:
        # This call created dest, so remove incomplete output on any extraction
        # failure before a caller can mistake partial logs for a valid archive.
        shutil.rmtree(dest, ignore_errors=True)
        raise


if __name__ == '__main__':
    if len(sys.argv) != 3:
        print(f"Usage: {sys.argv[0]} <archive> <destdir>", file=sys.stderr)
        sys.exit(1)

    safe_extract(os.path.realpath(sys.argv[1]), os.path.realpath(sys.argv[2]))
