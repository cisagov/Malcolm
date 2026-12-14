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


def restore_identity(
    identity: Dict[str, Dict[str, object]],
    malcolm_path: str,
    owner: Optional[Tuple[int, int]] = None,
    dry_run: bool = False,
) -> List[str]:
    """Write the identity files from an imported settings file into malcolm_path.

    Only the paths identity files live at are accepted: an entry for any other path raises
    ValueError before anything is written. Each file gets the mode it was exported with. Returns the
    paths written (or, in a dry run, that would be).
    """
    for relative in (identity or {}):
        if not _allowed(str(relative)):
            raise ValueError(f"settings file identity entry {relative!r} isn't an identity file")
    written: List[str] = []
    for relative, entry in sorted((identity or {}).items()):
        path = os.path.join(malcolm_path, relative)
        written.append(path)
        if dry_run:
            continue
        data = base64.b64decode(str(entry.get("data", "")))
        mode = int(entry.get("mode", 0o600)) & 0o777
        os.makedirs(os.path.dirname(path), exist_ok=True)
        # write privately first, then set the exported mode
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.chmod(path, mode)
        if owner:
            os.chown(path, int(owner[0]), int(owner[1]))
    return written


def identity_paths(identity: Dict[str, Dict[str, object]]) -> Iterable[str]:
    return sorted((identity or {}).keys())
