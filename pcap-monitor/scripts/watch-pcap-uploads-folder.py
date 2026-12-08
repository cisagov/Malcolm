#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# Copyright (c) 2026 Battelle Energy Alliance, LLC.  All rights reserved.

###################################################################################################
# Monitor a directory for PCAP files for processing (by moving them from upload/ to processed/)
#
# Run the script with --help for options
###################################################################################################

import argparse
import bz2
import gzip
import lzma
import glob
import logging
import magic
import os
import pathlib
import re
import signal
import stat
import sys
import tempfile
import time

import malcolm_utils
from malcolm_utils import sizeof_fmt, str2bool, remove_suffix, set_logging, get_verbosity_env_var_count
from pcap_utils import PCAP_MIME_TYPES
import upload_file_ops
import watch_common

###################################################################################################
scriptName = os.path.basename(__file__)
scriptPath = os.path.dirname(os.path.realpath(__file__))
origPath = os.getcwd()
shuttingDown = [False]

###################################################################################################
MINIMUM_CHECKED_FILE_SIZE_DEFAULT_BYTES = 24
try:
    MAXIMUM_CHECKED_FILE_SIZE_DEFAULT_BYTES = int(os.getenv('PCAP_UPLOAD_MAX_FILE_GB', '50')) * 1024 * 1024 * 1024
except:
    MAXIMUM_CHECKED_FILE_SIZE_DEFAULT_BYTES = 50 * 1024 * 1024 * 1024

ARCHIVE_OR_EVTX_MIME_TYPES = frozenset(
    [
        'application/gzip',
        'application/vnd.rar',
        'application/x-7z-compressed',
        'application/x-bzip2',
        'application/x-cpio',
        'application/x-gzip',
        'application/x-lzip',
        'application/x-lzma',
        'application/x-rar',
        'application/x-rar-compressed',
        'application/x-tar',
        'application/x-xz',
        'application/zip',
        # windows event logs (idaholab/Malcolm#465) will be handled here as well, as they
        # may be uploaded either as-is or compressed
        'application/x-ms-evtx',
    ]
)

RAW_COMPRESSED_PCAP_MIME_OPENERS = {
    'application/gzip': gzip.open,
    'application/x-gzip': gzip.open,
    'application/x-bzip2': bz2.open,
    'application/x-xz': lzma.open,
    'application/x-lzma': lzma.open,
}
TAR_COMPRESSED_EXTS = re.compile(
    r'\.(tgz|tbz2?|txz|tlz|tar\.(gz|bz2|xz|lz|lzma))$',
    flags=re.IGNORECASE,
)


###################################################################################################
# handle sigint/sigterm and set a global shutdown variable
def shutdown_handler(signum, frame):
    global shuttingDown
    shuttingDown[0] = True


###################################################################################################
def is_pcap_upload(file_mime, file_type):
    return (file_mime in PCAP_MIME_TYPES) or bool(re.search(r'pcap-?ng', file_type, re.IGNORECASE))


###################################################################################################
# Uploads are processed by this script as root, but the upload directory is writable by the
#   upload service (e.g., via SFTP), which can create symlinks and rename entries. Each upload is
#   opened once with O_NOFOLLOW, that descriptor is held until the upload has been placed or
#   deleted, and everything in between goes through it. See shared/bin/upload_file_ops.py.


###################################################################################################
def move_uploaded_file(pathname, fd, st, destination, uid, gid, file_mime, file_type, logger):
    target = upload_file_ops.place_from_descriptor(fd, st, pathname, destination, os.path.basename(pathname), uid, gid)
    if os.path.basename(target) != os.path.basename(pathname):
        logger.warning(f"{scriptName}:\t{os.path.basename(pathname)} already exists in {destination}, using {os.path.basename(target)}")
    logger.info(f"{scriptName}:\t🖅\t{pathname} [{file_mime}][{file_type}] to {target}")
    upload_file_ops.unlink_if_same(pathname, st, logger, scriptName)


###################################################################################################
def delete_uploaded_file(pathname, st, file_mime, file_type, reason, logger):
    logger.error(f"{scriptName}:\t🗑\t{pathname} ({sizeof_fmt(st.st_size)}, {file_mime}, {file_type}) {reason}, deleting")
    upload_file_ops.unlink_if_same(pathname, st, logger, scriptName)


###################################################################################################
def try_decompress_pcap_stream(pathname, source_fd, source_st, file_mime, pcap_dir, min_bytes, max_bytes, logger, uid, gid):
    """Decompress a raw single-stream upload when its payload is PCAP/PCAPNG.

    Container archives such as tar.gz continue through the existing Zeek/Filebeat archive path.
    Returns True when the upload was handled as a compressed PCAP, otherwise False.

    The upload is read through the caller's descriptor. The decompressed output is written to a
    temporary file in the upload directory and placed in pcap_dir through
    upload_file_ops.place_from_descriptor(),
    so neither the upload nor the temporary file is ever moved by name.
    """
    if (
        (file_mime not in RAW_COMPRESSED_PCAP_MIME_OPENERS)
        or (not os.path.isdir(pcap_dir))
        or TAR_COMPRESSED_EXTS.search(pathname)
    ):
        return False

    open_fn = RAW_COMPRESSED_PCAP_MIME_OPENERS[file_mime]
    temp_fd = None
    temp_path = None
    temp_st = None
    identified_pcap = False

    try:
        source_mode = stat.S_IMODE(source_st.st_mode) & 0o777
        # read through a duplicate so closing the stream leaves the caller's descriptor open
        read_fd = os.dup(source_fd)
        os.lseek(read_fd, 0, os.SEEK_SET)
        with os.fdopen(read_fd, 'rb') as source_file, open_fn(source_file, 'rb') as src:
            header = src.read(65536)
            if not header:
                return False

            payload_mime = magic.from_buffer(header, mime=True)
            payload_type = magic.from_buffer(header)
            identified_pcap = is_pcap_upload(payload_mime, payload_type)
            if not identified_pcap:
                return False

            temp_fd, temp_path = tempfile.mkstemp(dir=os.path.dirname(pathname), prefix='.pcap-decompress-')
            temp_st = os.fstat(temp_fd)
            # set ownership and mode through the open descriptor rather than by path
            os.fchown(temp_fd, uid, gid)
            os.fchmod(temp_fd, source_mode)
            total_bytes = len(header)
            if total_bytes > max_bytes:
                raise ValueError(f'decompressed PCAP exceeds {sizeof_fmt(max_bytes)}')
            upload_file_ops.write_all(temp_fd, header)

            while chunk := src.read(65536):
                total_bytes += len(chunk)
                if total_bytes > max_bytes:
                    raise ValueError(f'decompressed PCAP exceeds {sizeof_fmt(max_bytes)}')
                upload_file_ops.write_all(temp_fd, chunk)

        if total_bytes < min_bytes:
            raise ValueError(f'decompressed PCAP is smaller than {sizeof_fmt(min_bytes)}')

        output_name = re.sub(
            r'\.(gz|bz2|xz|lzma)$',
            '',
            os.path.basename(pathname),
            flags=re.IGNORECASE,
        )
        if output_name in ('', '.', '..') or os.path.basename(output_name) != output_name:
            raise ValueError(f'unsafe decompressed PCAP output name: {output_name!r}')

        pcap_dir_real = os.path.realpath(pcap_dir)
        output_path = os.path.realpath(os.path.join(pcap_dir_real, output_name))
        if os.path.commonpath((pcap_dir_real, output_path)) != pcap_dir_real:
            raise ValueError(f'decompressed PCAP output escapes destination: {output_name!r}')

        target = upload_file_ops.place_from_descriptor(
            temp_fd, os.fstat(temp_fd), temp_path, pcap_dir_real, output_name, uid, gid
        )
        logger.info(
            f"{scriptName}:\t🖅\t{pathname} [{file_mime}] decompressed to {target} "
            f"[{payload_mime}][{payload_type}]"
        )
        upload_file_ops.unlink_if_same(pathname, source_st, logger, scriptName)
        return True

    except Exception as genericError:
        if identified_pcap:
            logger.error(
                f"{scriptName}:\t🗑\t{pathname} compressed PCAP could not be processed: {genericError}, deleting"
            )
            upload_file_ops.unlink_if_same(pathname, source_st, logger, scriptName)
            return True
        return False

    finally:
        # unlink before closing, so the temporary file's inode can't be reused by another entry
        #   while its name is being compared
        if temp_path and temp_st:
            upload_file_ops.unlink_if_same(temp_path, temp_st, logger, scriptName)
        if temp_fd is not None:
            os.close(temp_fd)


###################################################################################################
def file_processor(pathname, **kwargs):
    uid = kwargs.get("uid")
    gid = kwargs.get("gid")
    pcapDir = kwargs.get("destination")
    zeekDir = kwargs.get("zeek")
    minBytes = kwargs.get("minBytes") or MINIMUM_CHECKED_FILE_SIZE_DEFAULT_BYTES
    maxBytes = kwargs.get("maxBytes") or MAXIMUM_CHECKED_FILE_SIZE_DEFAULT_BYTES
    logger = kwargs.get("logger") or logging

    logger.info(f"{scriptName}:\t👓\t{pathname}")

    time.sleep(0.1)
    try:
        opened = upload_file_ops.open_watched_upload(pathname, logger, scriptName)
        if opened is None:
            return
        fd, fileStat = opened

        # the descriptor stays open until the upload has been placed or deleted
        try:
            os.fchown(fd, uid, gid)

            # get the file magic mime type
            os.lseek(fd, 0, os.SEEK_SET)
            fileMime = magic.from_descriptor(fd, mime=True)
            os.lseek(fd, 0, os.SEEK_SET)
            fileType = magic.from_descriptor(fd)
            fileSize = fileStat.st_size

            if not upload_file_ops.same_directory_entry(pathname, fileStat):
                logger.warning(f"{scriptName}:\t{pathname} changed while being processed, skipping")
                return

            if not (minBytes <= fileSize <= maxBytes):
                delete_uploaded_file(pathname, fileStat, fileMime, fileType, "unacceptable file size", logger)
                return

            if os.path.isdir(pcapDir) and is_pcap_upload(fileMime, fileType):
                # a pcap file to be processed by dropping it into pcapDir
                move_uploaded_file(pathname, fd, fileStat, pcapDir, uid, gid, fileMime, fileType, logger)
                return

            if try_decompress_pcap_stream(
                pathname, fd, fileStat, fileMime, pcapDir, minBytes, maxBytes, logger, uid, gid
            ):
                # a raw-compressed PCAP was decompressed and placed in pcapDir
                return

            if os.path.isdir(zeekDir) and fileMime in ARCHIVE_OR_EVTX_MIME_TYPES:
                # looks like this is a compressed file (or evtx file), we're assuming it's:
                #  * a zeek log archive to be processed by filebeat
                #  * a windows event log archive to be processed into JSON and then also sent through filebeat
                move_uploaded_file(pathname, fd, fileStat, zeekDir, uid, gid, fileMime, fileType, logger)
                return

            delete_uploaded_file(pathname, fileStat, fileMime, fileType, "invalid file type", logger)

        finally:
            os.close(fd)

    except Exception as genericError:
        logger.critical(f"{scriptName}:\texception: {genericError}")


###################################################################################################
# main
def main():
    global shuttingDown

    parser = argparse.ArgumentParser(
        description=scriptName,
        add_help=True,
        usage='{} <arguments>'.format(scriptName),
    )
    parser.add_argument(
        '--verbose',
        '-v',
        action='count',
        default=get_verbosity_env_var_count("PCAP_PIPELINE_VERBOSITY"),
        help='Increase verbosity (e.g., -v, -vv, etc.)',
    )
    parser.add_argument(
        '-r',
        '--recursive-directory',
        dest='recursiveDir',
        help="If specified, monitor all directories with this name underneath --directory",
        metavar='<name>',
        type=str,
        required=False,
    )
    parser.add_argument(
        '--recursive',
        dest='recursiveAll',
        help="Monitor all directories underneath --directory",
        metavar='true|false',
        type=str2bool,
        nargs='?',
        const=True,
        default=False,
        required=False,
    )
    parser.add_argument(
        '-p',
        '--polling',
        dest='polling',
        help="Use polling (instead of inotify)",
        metavar='true|false',
        type=str2bool,
        nargs='?',
        const=True,
        default=os.getenv('PCAP_PIPELINE_POLLING', False),
        required=False,
    )
    parser.add_argument(
        '-c',
        '--closed-sec',
        dest='assumeClosedSec',
        help="When polling, assume a file is closed after this many seconds of inactivity",
        metavar='<seconds>',
        type=int,
        default=int(os.getenv('PCAP_PIPELINE_POLLING_ASSUME_CLOSED_SEC', str(watch_common.ASSUME_CLOSED_SEC_DEFAULT))),
        required=False,
    )
    parser.add_argument(
        '-i',
        '--in',
        dest='srcDir',
        help='Source directory to monitor',
        metavar='<directory>',
        type=str,
        default=os.path.join(
            remove_suffix(os.getenv('PCAP_PATH', '/pcap'), '/'), os.getenv('PCAP_PATH_UPLOAD_SUBDIR', 'upload')
        ),
        required=False,
    )
    parser.add_argument(
        '-o',
        '--out',
        dest='dstDir',
        help='Destination directory',
        metavar='<directory>',
        type=str,
        default=os.path.join(
            remove_suffix(os.getenv('PCAP_PATH', '/pcap'), '/'), os.getenv('PCAP_PATH_PROCESSED_SUBDIR', 'processed')
        ),
        required=False,
    )
    parser.add_argument(
        '-z',
        '--zeek',
        dest='zeekDir',
        help='Zeek upload directory',
        metavar='<directory>',
        type=str,
        default=os.path.join(
            remove_suffix(os.getenv('ZEEK_PATH', '/zeek'), '/'), os.getenv('ZEEK_PATH_UPLOAD_SUBDIR', 'upload')
        ),
        required=False,
    )
    parser.add_argument(
        '--min-bytes',
        dest='minBytes',
        help="Minimum size for checked files",
        metavar='<bytes>',
        type=int,
        default=MINIMUM_CHECKED_FILE_SIZE_DEFAULT_BYTES,
        required=False,
    )
    parser.add_argument(
        '--max-bytes',
        dest='maxBytes',
        help="Maximum size for checked files, in bytes",
        metavar='<bytes>',
        type=int,
        default=MAXIMUM_CHECKED_FILE_SIZE_DEFAULT_BYTES,
        required=False,
    )
    parser.add_argument(
        '-u',
        '--uid',
        dest='chownUid',
        help='UID to chown files',
        metavar='<integer>',
        type=int,
        default=int(os.getenv('PUID', os.getenv('DEFAULT_UID', '1000'))),
        required=False,
    )
    parser.add_argument(
        '-g',
        '--gid',
        dest='chownGid',
        help='UID to chown files',
        metavar='<integer>',
        type=int,
        default=int(os.getenv('PGID', os.getenv('DEFAULT_GID', '1000'))),
        required=False,
    )
    parser.add_argument(
        '--start-sleep',
        dest='startSleepSec',
        help="Sleep for this many seconds before starting",
        metavar='<seconds>',
        type=int,
        default=0,
        required=False,
    )

    try:
        args = parser.parse_args()
    except SystemExit as e:
        if e.code == 2:
            parser.print_help()
        sys.exit(e.code)

    args.verbose = set_logging(os.getenv("PCAP_PIPELINE_LOGLEVEL", ""), args.verbose, set_traceback_limit=True)
    logging.debug(os.path.join(scriptPath, scriptName))
    logging.debug(f"Arguments: {sys.argv[1:]}")
    logging.debug(f"Arguments: {args}")

    # handle sigint and sigterm for graceful shutdown
    signal.signal(signal.SIGINT, shutdown_handler)
    signal.signal(signal.SIGTERM, shutdown_handler)

    # sleep for a bit if requested
    sleepCount = 0
    while (not shuttingDown[0]) and (sleepCount < args.startSleepSec):
        time.sleep(1)
        sleepCount += 1

    args.dstDir = remove_suffix(args.dstDir, '/')
    args.srcDir = remove_suffix(args.srcDir, '/')
    args.zeekDir = remove_suffix(args.zeekDir, '/')

    # if directory to monitor doesn't exist, create it now
    if not os.path.isdir(args.srcDir):
        logging.info(f'{scriptName}:\tcreating "{args.srcDir}" to monitor')
        pathlib.Path(args.srcDir).mkdir(parents=False, exist_ok=True)

    # if recursion was requested, get list of directories to monitor
    watchDirs = []
    while len(watchDirs) == 0:
        if args.recursiveDir is None:
            watchDirs = [args.srcDir]
        else:
            watchDirs = glob.glob(f'{args.srcDir}/**/{args.recursiveDir}', recursive=True)

    watch_common.WatchAndProcessDirectory(
        watchDirs,
        args.polling,
        args.recursiveAll,
        file_processor,
        {
            "logger": logging,
            "destination": args.dstDir,
            "zeek": args.zeekDir,
            "uid": args.chownUid,
            "gid": args.chownGid,
            "minBytes": args.minBytes,
            "maxBytes": args.maxBytes,
        },
        args.assumeClosedSec,
        shuttingDown,
        logging,
    )


if __name__ == '__main__':
    main()
