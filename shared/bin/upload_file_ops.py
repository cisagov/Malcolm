#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# Copyright (c) 2026 Battelle Energy Alliance, LLC.  All rights reserved.

###################################################################################################
# Helpers for processes that run as root and handle entries in a directory other users can write
#   to (the upload watchers in pcap-monitor and filebeat). Entries there are untrusted: anyone who
#   can write to the directory can create symlinks and replace an entry with a rename at any moment.
#
#   The rules these helpers follow:
#   - An entry is opened once, with O_NOFOLLOW, and everything after that (ownership, type
#     detection, placing it in its destination) goes through that descriptor rather than the name.
#   - Symlinks and other non-regular entries are removed, never opened or followed.
#   - Placing a file in a destination never moves a name that was checked earlier. On the same
#     mount the entry is hard-linked (or renamed, where hard links aren't supported) and the result
#     is checked against the descriptor; otherwise, and on a mismatch, the file is copied from the
#     descriptor into a new file created with O_EXCL. An existing destination entry is never
#     replaced or followed.
#   - A source entry is unlinked only if it still refers to the file that was opened.
#
#   See "Privileged file handling" in docs/contributing-security-model.md.
#
#   Linux only. Standard library only, so it can be loaded and tested without the container images.
###################################################################################################

import errno
import os
import pathlib
import shutil
import stat

COPY_CHUNK_BYTES = 1024 * 1024
KERNEL_COPY_CHUNK_BYTES = 64 * 1024 * 1024

# O_NONBLOCK keeps a fifo swapped in after an lstat() from blocking the open
UPLOAD_OPEN_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC


class EntryChangedError(Exception):
    """The entry opened is not the one an earlier lstat() described."""


###################################################################################################
def same_file(st_a, st_b):
    return (st_a.st_dev, st_a.st_ino) == (st_b.st_dev, st_b.st_ino)


def same_directory_entry(pathname, st):
    """True if pathname still refers (without following symlinks) to the regular file described by st."""
    try:
        cur = os.lstat(pathname)
    except FileNotFoundError:
        return False
    return stat.S_ISREG(cur.st_mode) and same_file(cur, st)


###################################################################################################
def open_nofollow(pathname, expected=None):
    """Open pathname without following symlinks and verify it's a regular file.

    Returns (fd, stat_result). Raises OSError (ELOOP for a symlink), ValueError for any other
    non-regular file, or EntryChangedError if expected (an earlier lstat() result) is given and
    the file opened isn't the one it describes. The caller is responsible for closing the descriptor.
    """
    fd = os.open(pathname, UPLOAD_OPEN_FLAGS)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError('not a regular file')
        if (expected is not None) and (not same_file(st, expected)):
            raise EntryChangedError('entry changed before it could be opened')
        return fd, st
    except Exception:
        os.close(fd)
        raise


def _unlink_non_directory(pathname):
    try:
        os.unlink(pathname)
    except (FileNotFoundError, IsADirectoryError, PermissionError):
        # PermissionError: unlink() of a directory reports EPERM on some filesystems
        pass


def open_watched_upload(pathname, logger, name=''):
    """Open an entry in a watched upload directory for processing.

    Returns (fd, stat_result) for a regular file, or None when there is nothing to process: the
    entry is gone or is a directory, was removed because it is a symlink or other non-regular
    entry, or changed between the lstat() and the open (its replacement gets its own event).
    Entries in the upload directory are only ever unlinked here, never removed recursively.
    """
    try:
        lst = os.lstat(pathname)
    except FileNotFoundError:
        return None
    if stat.S_ISDIR(lst.st_mode):
        return None
    if not stat.S_ISREG(lst.st_mode):
        logger.warning(f"{name}:\t🗑\t{pathname} is not a regular file (e.g., a symlink), removing")
        _unlink_non_directory(pathname)
        return None
    try:
        return open_nofollow(pathname, expected=lst)
    except FileNotFoundError:
        return None
    except EntryChangedError:
        logger.warning(f"{name}:\t{pathname} changed before it could be opened, skipping")
        return None
    except (OSError, ValueError) as openError:
        # replaced with a symlink or other non-regular file since the lstat()
        logger.warning(f"{name}:\t🗑\t{pathname} could not be opened safely ({openError}), removing")
        _unlink_non_directory(pathname)
        return None


###################################################################################################
def unlink_if_same(pathname, st, logger=None, name=''):
    """Remove pathname only if it still refers to the file described by st."""
    if same_directory_entry(pathname, st):
        try:
            os.unlink(pathname)
            return True
        except FileNotFoundError:
            pass
    elif os.path.lexists(pathname) and logger:
        logger.warning(f"{name}:\t{pathname} was replaced while being processed, leaving it in place")
    return False


def remove_destination_entry(pathname):
    """Remove whatever pathname refers to in a destination directory, without following links.

    Used only for an entry this process just put in a destination and found not to be the file it
    meant to place, which may be a directory swapped into the upload directory and moved by rename.
    """
    try:
        if stat.S_ISDIR(os.lstat(pathname).st_mode):
            # rmtree is resistant to symlink attacks on Linux (it works through directory descriptors)
            shutil.rmtree(pathname)
        else:
            os.unlink(pathname)
    except FileNotFoundError:
        pass


###################################################################################################
def candidate_names(basename):
    """Yield basename, then basename with a numeric segment ahead of its extension chain.

    The extension chain (.pcap, .tar.gz, etc.) still identifies the format, the name before the first
    dot is unchanged, and the tag splitting for both PCAP and Zeek log uploads drops all-digit
    segments.
    """
    yield basename
    suffix = ''.join(pathlib.Path(basename).suffixes)
    prefix = basename[: -len(suffix)] if suffix else basename
    counter = 1
    while True:
        yield f"{prefix}.{counter}{suffix}"
        counter += 1


def write_all(fd, data):
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view) :]


def copy_descriptor(in_fd, out_fd):
    """Copy the whole file open on in_fd into out_fd, returning the number of bytes copied.

    Uses copy_file_range, which stays in the kernel and can reflink or copy server-side when both
    descriptors are on the same filesystem (bind mounts of one host filesystem included), falling
    back to sendfile and then to pread/pwrite when a method is unsupported for these descriptors.
    Offsets are explicit throughout, so a fallback partway through continues where the previous
    method stopped. A method that reports end of file before the file's size is treated as
    unsupported rather than trusted, since copy_file_range has done that on some filesystems.
    """
    methods = (['copy_file_range'] if hasattr(os, 'copy_file_range') else []) + ['sendfile', 'pread']
    offset = 0
    while methods:
        method = methods[0]
        try:
            if method == 'copy_file_range':
                n = os.copy_file_range(in_fd, out_fd, KERNEL_COPY_CHUNK_BYTES, offset, offset)
            elif method == 'sendfile':
                os.lseek(out_fd, offset, os.SEEK_SET)
                n = os.sendfile(out_fd, in_fd, offset, KERNEL_COPY_CHUNK_BYTES)
            else:
                chunk = os.pread(in_fd, COPY_CHUNK_BYTES, offset)
                n = len(chunk)
                view = memoryview(chunk)
                pos = offset
                while view:
                    written = os.pwrite(out_fd, view, pos)
                    view = view[written:]
                    pos += written
        except OSError as copyError:
            if method == 'pread' or copyError.errno in (errno.ENOSPC, errno.EDQUOT, errno.EIO):
                raise
            methods.pop(0)
            continue
        if n == 0:
            if method != 'pread' and offset < os.fstat(in_fd).st_size:
                methods.pop(0)
                continue
            break
        offset += n
    return offset


###################################################################################################
def place_from_descriptor(fd, st, source_path, destination, basename, uid, gid):
    """Put the file open on fd into destination under basename, never replacing an existing entry.

    source_path is the directory entry fd was opened from. When destination is on the same mount,
    that entry is hard-linked into destination, or renamed there if the filesystem can't hard-link
    it, and kept only if the new entry is the file described by st. A mismatched entry is removed
    right away, before any watcher on destination would act on it, since those process a newly
    created entry only after it has been quiet for their polling interval. Otherwise, and across
    mounts, the file is copied from fd into a new file created with O_EXCL, which is given uid/gid,
    the source mode bits and timestamps. Returns the path written.
    """
    use_rename = False
    for name in candidate_names(basename):
        target = os.path.join(destination, name)
        try:
            os.link(source_path, target, follow_symlinks=False)
        except FileExistsError:
            continue
        except OSError as linkError:
            # EXDEV is a different mount and ENOENT a vanished source entry; both go to the copy.
            #   Any other failure (EPERM, EOPNOTSUPP, EMLINK) means no hard link here, and a rename
            #   on the same mount is still cheaper than a copy, but only for the entry we opened.
            use_rename = linkError.errno not in (errno.EXDEV, errno.ENOENT) and same_directory_entry(
                source_path, st
            )
            break
        if same_directory_entry(target, st):
            return target
        remove_destination_entry(target)
        break

    if use_rename:
        for name in candidate_names(basename):
            target = os.path.join(destination, name)
            # os.rename replaces an existing destination, so skip names already taken. Nothing but
            #   the calling watcher writes into destination, so the check can only race with another
            #   worker placing an upload of the same name at the same moment.
            if os.path.lexists(target):
                continue
            try:
                os.rename(source_path, target)
            except OSError:
                break
            if same_directory_entry(target, st):
                return target
            remove_destination_entry(target)
            break

    for name in candidate_names(basename):
        target = os.path.join(destination, name)
        try:
            out_fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        except FileExistsError:
            continue
        copied = False
        try:
            copy_descriptor(fd, out_fd)
            os.fchown(out_fd, uid, gid)
            os.fchmod(out_fd, stat.S_IMODE(st.st_mode) & 0o777)
            os.utime(out_fd, ns=(st.st_atime_ns, st.st_mtime_ns))
            copied = True
        finally:
            os.close(out_fd)
            if not copied:
                try:
                    os.unlink(target)
                except FileNotFoundError:
                    pass
        return target
