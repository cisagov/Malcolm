#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# Copyright (c) 2026 Battelle Energy Alliance, LLC.  All rights reserved.

"""A Malcolm's identity: the authentication files outside the config directory.

These are the HTTPS certificate, the log forwarder CA and certificates, the local users (htpasswd),
the LDAP configuration, the OpenSearch accounts (.curlrc files) and the OpenSearch keystore. Only an
encrypted settings file export carries them (as an "identity" section), so a Malcolm rebuilt from it
keeps the same certificates, accounts and users, and its Hedgehogs keep working.
"""

import base64
import fnmatch
import glob
import os
import stat

from typing import Dict, Iterable, List, Optional, Tuple

# paths relative to the Malcolm directory (glob patterns)
IDENTITY_PATTERNS: Tuple[str, ...] = (
    "nginx/htpasswd",
    "nginx/nginx_ldap.conf",
    "nginx/certs/*.pem",
    "logstash/certs/*",
    "filebeat/certs/*",
    ".opensearch.primary.curlrc",
    ".opensearch.secondary.curlrc",
    "opensearch/opensearch.keystore",
)


def _allowed(relative_path: str) -> bool:
    normalized = os.path.normpath(relative_path).replace(os.sep, "/")
    if normalized != relative_path or normalized.startswith(("../", "/")) or (normalized == ".."):
        return False
    return any(fnmatch.fnmatchcase(normalized, pattern) for pattern in IDENTITY_PATTERNS)


def collect_identity(malcolm_path: str) -> Dict[str, Dict[str, object]]:
    """{relative path: {"mode": int, "data": base64}} for each identity file that exists."""
    identity: Dict[str, Dict[str, object]] = {}
    for pattern in IDENTITY_PATTERNS:
        for path in sorted(glob.glob(os.path.join(malcolm_path, pattern))):
            if not os.path.isfile(path):
                continue
            relative = os.path.relpath(path, malcolm_path).replace(os.sep, "/")
            with open(path, "rb") as f:
                identity[relative] = {
                    "mode": stat.S_IMODE(os.stat(path).st_mode),
                    "data": base64.b64encode(f.read()).decode("ascii"),
                }
    return identity


def _decode_identity(identity: Dict[str, Dict[str, object]]) -> List[Tuple[str, bytes, int]]:
    """(relative path, contents, mode) for every entry, or ValueError naming the first bad one."""
    decoded: List[Tuple[str, bytes, int]] = []
    for relative, entry in sorted((identity or {}).items()):
        if not _allowed(str(relative)):
            raise ValueError(f"settings file identity entry {relative!r} isn't an identity file")
        try:
            data = base64.b64decode(str(entry.get("data", "")), validate=True)
            mode = int(entry.get("mode", 0o600)) & 0o777
        except Exception as e:
            raise ValueError(f"settings file identity entry {relative!r} can't be read ({e})") from e
        decoded.append((str(relative), data, mode))
    return decoded


def restore_identity(
    identity: Dict[str, Dict[str, object]],
    malcolm_path: str,
    owner: Optional[Tuple[int, int]] = None,
    dry_run: bool = False,
) -> List[str]:
    """Write the identity files from an imported settings file into malcolm_path, as a set.

    Every entry is checked first (only the paths identity files live at are accepted, and each must
    decode), and each file is written beside its destination before any destination is replaced,
    so a bad entry or a failed write (e.g., a full disk) leaves the existing files as they were.
    Each file gets the mode it was exported with. Returns the paths written (or, in a dry run, that
    would be). Raises ValueError for a bad entry, OSError for a failed write.
    """
    decoded = _decode_identity(identity)
    written = [os.path.join(malcolm_path, relative) for relative, _, _ in decoded]
    if dry_run:
        return written

    staged: List[Tuple[str, str]] = []
    try:
        for (relative, data, mode), path in zip(decoded, written):
            os.makedirs(os.path.dirname(path), exist_ok=True)
            temp_path = os.path.join(os.path.dirname(path), f".{os.path.basename(path)}.restoring")
            # write privately first, then set the exported mode
            fd = os.open(temp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            staged.append((temp_path, path))
            with os.fdopen(fd, "wb") as f:
                f.write(data)
            os.chmod(temp_path, mode)
            if owner:
                os.chown(temp_path, int(owner[0]), int(owner[1]))
    except BaseException:
        for temp_path, _ in staged:
            try:
                os.remove(temp_path)
            except OSError:
                pass
        raise

    # renaming within a directory doesn't fail for want of space, so the set goes in whole
    for temp_path, path in staged:
        os.replace(temp_path, path)
    return written


def identity_paths(identity: Dict[str, Dict[str, object]]) -> Iterable[str]:
    return sorted((identity or {}).keys())
