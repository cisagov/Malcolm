#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# Copyright (c) 2026 Battelle Energy Alliance, LLC.  All rights reserved.

"""Authentication setup operations shared by control.py and the installer.

Nothing in here prompts, displays anything, or reads globals: each function takes the paths and
values it needs and does one job (hash a password, write the admin account, generate certificates,
generate internal passwords, run an OpenSearch keystore command, and so on). Callers decide what
to ask the user and when to do it.
"""

import base64
import glob
import hashlib
import logging
import os
import re
import secrets
import shutil
import stat
import string
import tempfile

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from scripts.malcolm_common import (
    DotEnvDynamic,
    EnvValue,
    GetUidGidFromEnv,
    LocalPathForContainerBindMount,
    UpdateEnvFiles,
)
from scripts.malcolm_constants import PLATFORM_WINDOWS
from scripts.malcolm_utils import (
    EscapeForCurl,
    openssl_self_signed_keygen,
    ParseCurlFile,
    run_process,
    touch,
    which,
)

###################################################################################################
# limits on the administrator account and other values the user types in

USERNAME_REGEX = re.compile(r'^[a-zA-Z][a-zA-Z0-9_\-.]+$')
USERNAME_MIN_LEN = 4
USERNAME_MAX_LEN = 32
PASSWORD_MIN_LEN = 8
PASSWORD_MAX_LEN = 128
NETBOX_TOKEN_LEN = 40


def valid_admin_username(username: str) -> bool:
    return (
        isinstance(username, str)
        and bool(USERNAME_REGEX.match(username))
        and (USERNAME_MIN_LEN <= len(username) <= USERNAME_MAX_LEN)
    )


def valid_admin_password(password: str) -> bool:
    return isinstance(password, str) and (PASSWORD_MIN_LEN <= len(password) <= PASSWORD_MAX_LEN)


def valid_opensearch_username(username: str) -> bool:
    # curl's "user" option splits on the first colon
    return isinstance(username, str) and (len(username) > 0) and (':' not in username)


def valid_netbox_token(token: str) -> bool:
    return (
        isinstance(token, str)
        and (len(token) == NETBOX_TOKEN_LEN)
        and all(c in string.hexdigits for c in token)
    )


###################################################################################################
# where things live

FILE_MODE_SECRET = stat.S_IRUSR | stat.S_IWUSR  # 0600
FILE_MODE_SHARED = stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP | stat.S_IROTH  # 0644


@dataclass(frozen=True)
class AuthPaths:
    """The files auth setup reads and writes, for one Malcolm directory and config directory."""

    malcolm_path: str
    config_dir: str

    @property
    def nginx_certs_dir(self) -> str:
        return os.path.join(self.malcolm_path, 'nginx', 'certs')

    @property
    def logstash_certs_dir(self) -> str:
        return os.path.join(self.malcolm_path, 'logstash', 'certs')

    @property
    def filebeat_certs_dir(self) -> str:
        return os.path.join(self.malcolm_path, 'filebeat', 'certs')

    @property
    def htpasswd(self) -> str:
        return os.path.join(self.malcolm_path, 'nginx', 'htpasswd')

    @property
    def ldap_conf(self) -> str:
        return os.path.join(self.malcolm_path, 'nginx', 'nginx_ldap.conf')

    @property
    def htadmin_metadata(self) -> str:
        return os.path.join(self.malcolm_path, 'htadmin', 'metadata')

    @property
    def auth_env(self) -> str:
        return os.path.join(self.config_dir, 'auth.env')

    def env_file(self, name: str) -> str:
        return os.path.join(self.config_dir, name)

    def opensearch_curlrc(self, instance: str = 'primary') -> str:
        return os.path.join(self.malcolm_path, f'.opensearch.{instance}.curlrc')


###################################################################################################
# SHA-512 crypt ("$6$"), as produced by `openssl passwd -6` and glibc/libxcrypt crypt(3)
#
# Implemented here with hashlib so no external tool or library is needed (the crypt module was
# removed in Python 3.13, and macOS's LibreSSL `openssl passwd` has no -6). The algorithm is
# Ulrich Drepper's "Unix crypt using SHA-256 and SHA-512" specification. The same hash works in
# nginx's htpasswd, htadmin, and /etc/shadow (via auth.env) in the upload container.

_CRYPT_B64 = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
_SHA512_CRYPT_ROUNDS_DEFAULT = 5000
_SHA512_CRYPT_ROUNDS_MIN = 1000
_SHA512_CRYPT_ROUNDS_MAX = 999999999
_SHA512_CRYPT_SALT_MAX = 16
# byte order for encoding the final digest, three bytes (four characters) at a time
_SHA512_CRYPT_ORDER = (
    (0, 21, 42), (22, 43, 1), (44, 2, 23), (3, 24, 45), (25, 46, 4), (47, 5, 26), (6, 27, 48),
    (28, 49, 7), (50, 8, 29), (9, 30, 51), (31, 52, 10), (53, 11, 32), (12, 33, 54), (34, 55, 13),
    (56, 14, 35), (15, 36, 57), (37, 58, 16), (59, 17, 38), (18, 39, 60), (40, 61, 19), (62, 20, 41),
)  # fmt: skip


def _crypt_b64_triplet(b2: int, b1: int, b0: int, n: int) -> str:
    w = (b2 << 16) | (b1 << 8) | b0
    chars = []
    for _ in range(n):
        chars.append(_CRYPT_B64[w & 0x3F])
        w >>= 6
    return ''.join(chars)


def random_crypt_salt(length: int = _SHA512_CRYPT_SALT_MAX) -> str:
    return ''.join(secrets.choice(_CRYPT_B64) for _ in range(length))


def sha512_crypt(password: str, salt: Optional[str] = None, rounds: int = _SHA512_CRYPT_ROUNDS_DEFAULT) -> str:
    """Hash password as "$6$salt$hash" ("$6$rounds=N$salt$hash" for a non-default round count).

    A random 16-character salt is used if none is given; a longer salt is truncated to 16
    characters, as crypt(3) does.
    """
    pw = password.encode('utf-8') if isinstance(password, str) else bytes(password)
    salt_str = random_crypt_salt() if salt is None else str(salt)
    if '$' in salt_str:
        raise ValueError('salt may not contain "$"')
    salt_str = salt_str[:_SHA512_CRYPT_SALT_MAX]
    sb = salt_str.encode('utf-8')
    explicit_rounds = rounds != _SHA512_CRYPT_ROUNDS_DEFAULT
    rounds = max(_SHA512_CRYPT_ROUNDS_MIN, min(_SHA512_CRYPT_ROUNDS_MAX, int(rounds)))

    b = hashlib.sha512(pw + sb + pw).digest()
    a = hashlib.sha512(pw + sb)
    n = len(pw)
    while n > 64:
        a.update(b)
        n -= 64
    a.update(b[:n])
    n = len(pw)
    while n:
        a.update(b if (n & 1) else pw)
        n >>= 1
    a = a.digest()

    dp = hashlib.sha512(pw * len(pw)).digest()
    p = (dp * (len(pw) // 64 + 1))[: len(pw)]
    ds = hashlib.sha512(sb * (16 + a[0])).digest()
    s = (ds * (len(sb) // 64 + 1))[: len(sb)]

    c = a
    for i in range(rounds):
        h = hashlib.sha512()
        h.update(p if (i & 1) else c)
        if i % 3:
            h.update(s)
        if i % 7:
            h.update(p)
        h.update(c if (i & 1) else p)
        c = h.digest()

    encoded = ''.join(_crypt_b64_triplet(c[x], c[y], c[z], 4) for x, y, z in _SHA512_CRYPT_ORDER)
    encoded += _crypt_b64_triplet(0, 0, c[63], 2)
    rounds_part = f'rounds={rounds}$' if explicit_rounds else ''
    return f'$6${rounds_part}{salt_str}${encoded}'


###################################################################################################
# random secrets

PASSWORD_ALPHABET = string.ascii_letters + string.digits + '_'
API_KEY_ALPHABET = string.ascii_letters + string.digits + '%@<=>?~^_-'


def random_secret(length: int, alphabet: str = PASSWORD_ALPHABET) -> str:
    return ''.join(secrets.choice(alphabet) for _ in range(length))


###################################################################################################
# administrator account (auth.env for htadmin and the upload container, htpasswd for nginx)


def admin_username(paths: AuthPaths) -> Optional[str]:
    """The administrator username currently in auth.env, or None."""
    return _env_values(paths.auth_env).get('MALCOLM_USERNAME') or None


def set_admin_credentials(
    paths: AuthPaths,
    username: str,
    password: Optional[str] = None,
    password_hash: Optional[str] = None,
    htpasswd_hash: Optional[str] = None,
) -> None:
    """Write the administrator account to auth.env and htpasswd.

    Give either the password, or password_hash (a crypt(3) hash such as "$6$..."). The same hash
    goes in both files unless htpasswd_hash is given for htpasswd. Other users' htpasswd lines are
    kept; if the administrator username changed, the previous administrator's line is removed.

    Raises ValueError for a missing password/hash, or RuntimeError if auth.env can't be written.
    """
    if not username:
        raise ValueError('administrator username is required')
    if not password_hash:
        if not password:
            raise ValueError('administrator password or password hash is required')
        password_hash = sha512_crypt(password)
    htpasswd_hash = htpasswd_hash or password_hash

    previous_username = admin_username(paths)

    # auth.env holds the hash base64-encoded, which keeps dotenv from interpreting the $ characters
    encoded_hash = base64.b64encode(password_hash.encode()).decode('ascii')
    if not UpdateEnvFiles(
        [
            EnvValue(True, paths.auth_env, 'MALCOLM_USERNAME', username),
            EnvValue(True, paths.auth_env, 'MALCOLM_PASSWORD', encoded_hash),
        ],
        FILE_MODE_SECRET,
    ):
        raise RuntimeError(f'Unable to write administrator account to {paths.auth_env}')

    replace_htpasswd_user(
        paths.htpasswd,
        username,
        htpasswd_hash,
        remove_users=[previous_username] if previous_username and (previous_username != username) else None,
    )

    _touch_htadmin_metadata(paths)


def _touch_htadmin_metadata(paths: AuthPaths) -> None:
    os.makedirs(os.path.dirname(paths.htadmin_metadata), exist_ok=True)
    touch(paths.htadmin_metadata)


def admin_password_hash(paths: AuthPaths) -> Optional[str]:
    """The administrator's crypt(3) hash from auth.env, or None if none is stored."""
    encoded = _env_values(paths.auth_env).get('MALCOLM_PASSWORD')
    # auth.env.example's placeholder (XXXX...==) isn't a password
    if (not encoded) or all(c in 'xX=' for c in encoded):
        return None
    try:
        return base64.b64decode(encoded).decode('utf-8') or None
    except Exception:
        return None


def htpasswd_hash(htpasswd_file: str, username: str) -> Optional[str]:
    """username's hash in an htpasswd file, or None."""
    if not (username and os.path.isfile(htpasswd_file)):
        return None
    with open(htpasswd_file, 'r') as f:
        for line in f:
            name, sep, hashed = line.rstrip('\n').partition(':')
            if sep and (name == username) and hashed:
                return hashed
    return None


def rename_admin(paths: AuthPaths, new_username: str) -> None:
    """Change the administrator's username, keeping the password.

    auth.env keeps its hash. The htpasswd line keeps the hash it has (which differs from auth.env's
    after a password change in htadmin), or gets auth.env's if there's no line. Raises ValueError if
    no password is stored to keep.
    """
    if not valid_admin_username(new_username):
        raise ValueError(f'"{new_username}" is not a valid administrator username')
    previous_username = admin_username(paths)
    if previous_username == new_username:
        return
    stored_hash = admin_password_hash(paths)
    if not stored_hash:
        raise ValueError('no administrator password is stored, so one is needed to change the username')
    line_hash = htpasswd_hash(paths.htpasswd, previous_username) or stored_hash
    if not UpdateEnvFiles([EnvValue(True, paths.auth_env, 'MALCOLM_USERNAME', new_username)], FILE_MODE_SECRET):
        raise RuntimeError(f'Unable to write administrator account to {paths.auth_env}')
    replace_htpasswd_user(
        paths.htpasswd,
        new_username,
        line_hash,
        remove_users=[previous_username] if previous_username else None,
    )
    _touch_htadmin_metadata(paths)


def replace_htpasswd_user(
    htpasswd_file: str,
    username: str,
    password_hash: str,
    remove_users: Optional[Sequence[str]] = None,
) -> None:
    """Set username's line in an htpasswd file, leaving other users' lines alone.

    Lines for username and for any of remove_users are dropped, then "username:hash" is appended.
    A new file is created 0640; an existing file keeps its mode.
    """
    drop = {username, *(remove_users or ())}
    lines = []
    exists = os.path.isfile(htpasswd_file)
    if exists:
        with open(htpasswd_file, 'r') as f:
            lines = [line for line in f.readlines() if line.strip() and (line.split(':', 1)[0] not in drop)]
    lines = [line if line.endswith('\n') else f'{line}\n' for line in lines]
    lines.append(f'{username}:{password_hash}\n')
    os.makedirs(os.path.dirname(htpasswd_file) or '.', exist_ok=True)
    with open(htpasswd_file, 'w') as f:
        f.writelines(lines)
    if not exists:
        os.chmod(htpasswd_file, stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP)


###################################################################################################
# LDAP


def write_ldap_conf_template(ldap_conf_file: str, server_type: str = 'winldap', start_tls: bool = False) -> None:
    """Write a sample nginx_ldap.conf (the user edits it by hand for their directory server)."""
    ldap_proto = 'ldap://' if start_tls else 'ldaps://'
    ldap_host = "ds.example.com"
    ldap_port = 3268 if start_tls else 3269
    if server_type == "openldap":
        ldap_uri = 'DC=example,DC=com?uid?sub?(objectClass=posixAccount)'
        ldap_group_attr = "memberUid"
        ldap_group_attr_is_dn = "off"
    else:
        ldap_uri = 'DC=example,DC=com?sAMAccountName?sub?(objectClass=person)'
        ldap_group_attr = "member"
        ldap_group_attr_is_dn = "on"
    with open(ldap_conf_file, 'w') as f:
        f.write('# This is a sample configuration for the ldap_server section of nginx.conf.\n')
        f.write('# Yours will vary depending on how your Active Directory/LDAP server is configured.\n')
        f.write('# See https://github.com/kvspb/nginx-auth-ldap#available-config-parameters for options.\n\n')
        f.write('ldap_server ad_server {\n')
        f.write(f'  url "{ldap_proto}{ldap_host}:{ldap_port}/{ldap_uri}";\n\n')
        f.write('  binddn "bind_dn";\n')
        f.write('  binddn_passwd "bind_dn_password";\n\n')
        f.write(f'  group_attribute {ldap_group_attr};\n')
        f.write(f'  group_attribute_is_dn {ldap_group_attr_is_dn};\n')
        f.write('  require group "CN=malcolm,OU=groups,DC=example,DC=com";\n')
        f.write('  require valid_user;\n')
        f.write('  satisfy all;\n')
        f.write('}\n\n')
        f.write('auth_ldap_cache_enabled on;\n')
        f.write('auth_ldap_cache_expiration_time 10000;\n')
        f.write('auth_ldap_cache_size 1000;\n')
    os.chmod(ldap_conf_file, FILE_MODE_SHARED)


###################################################################################################
# self-signed certificates


def _keygen_temp_dir(temp_dir: Optional[str]) -> Optional[str]:
    return temp_dir if (temp_dir and os.path.isdir(str(temp_dir))) else None


def _staging_dir(dest_dir: str, purpose: str) -> tempfile.TemporaryDirectory:
    """A temporary directory beside dest_dir (so its files can be renamed into dest_dir), removed
    with whatever's left in it."""
    os.makedirs(dest_dir, exist_ok=True)
    return tempfile.TemporaryDirectory(dir=os.path.dirname(os.path.abspath(dest_dir)), prefix=f'.{purpose}-')


def _check_staged(files: Dict[str, str], expected: Iterable[str], what: str) -> None:
    missing = [name for name in expected if not (name in files and _nonempty(files[name]))]
    if missing:
        raise RuntimeError(f'Unable to generate {what}: {", ".join(missing)} missing or empty')


def _nonempty(path: str) -> bool:
    return os.path.isfile(path) and (os.path.getsize(path) > 0)


def _replace_with_staged(dest_dir: str, new_files: Dict[str, str], stale_glob: Optional[str] = '*') -> List[str]:
    """Move new_files ({name: staged path}) into dest_dir, each replacing the file of that name, then
    remove the other files stale_glob matches there (what the old set had that the new one
    doesn't). Returns the paths written."""
    written = []
    for name, staged in new_files.items():
        dest = os.path.join(dest_dir, name)
        os.replace(staged, dest)
        written.append(dest)
    for old_file in glob.glob(os.path.join(dest_dir, stale_glob)) if stale_glob else []:
        if (os.path.basename(old_file) not in new_files) and os.path.isfile(old_file):
            os.remove(old_file)
    return written


def generate_web_certs(
    paths: AuthPaths,
    openssl: Optional[str] = None,
    temp_dir: Optional[str] = None,
    debug: bool = False,
) -> List[str]:
    """(Re)generate the self-signed HTTPS key/certificate/dhparam in nginx/certs.

    The new set is generated and checked before it replaces the existing one, so a failure (openssl
    missing or failing, a full disk) leaves the existing certificate in place. Other *.pem files in
    nginx/certs are removed once the new set is in.

    Returns the paths of the files written (key.pem, cert.pem, dhparam.pem).
    """
    certs_dir = paths.nginx_certs_dir
    with _staging_dir(certs_dir, 'certs') as staging:
        files = openssl_self_signed_keygen(
            openssl=openssl,
            outdir=staging,
            dhparam_prefix='dhparam',
            ca_prefix=None,
            server_prefix='server',
            temp_dir=_keygen_temp_dir(temp_dir),
            debug=debug,
        )
        if files is None:
            raise RuntimeError('Unable to generate HTTPS certificates (is openssl installed?)')
        renames = {'server.key': 'key.pem', 'server.crt': 'cert.pem'}
        new_files = {renames.get(os.path.basename(f), os.path.basename(f)): f for f in files}
        _check_staged(new_files, ('key.pem', 'cert.pem', 'dhparam.pem'), 'HTTPS certificates')
        return _replace_with_staged(certs_dir, new_files, '*.pem')


def generate_forwarder_certs(
    paths: AuthPaths,
    openssl: Optional[str] = None,
    temp_dir: Optional[str] = None,
    debug: bool = False,
) -> None:
    """(Re)generate the CA, Logstash server and forwarder client certificates.

    logstash/certs gets the CA and server key/certificate; filebeat/certs gets the client
    key/certificate and a copy of the CA certificate. The new set is generated and checked before
    it replaces anything, so a failure leaves the existing certificates (and the sensors using
    them) working; once it's in, anything else in either directory is removed.
    """
    with _staging_dir(paths.logstash_certs_dir, 'certs') as logstash_staging, _staging_dir(
        paths.filebeat_certs_dir, 'certs'
    ) as filebeat_staging:
        files = openssl_self_signed_keygen(
            openssl=openssl,
            outdir=logstash_staging,
            ca_prefix='ca',
            server_prefix='server',
            client_prefix='client',
            clients=1,
            temp_dir=_keygen_temp_dir(temp_dir),
            debug=debug,
        )
        if files is None:
            raise RuntimeError('Unable to generate forwarder certificates (is openssl installed?)')
        generated = {os.path.basename(f): f for f in files}
        _check_staged(
            generated,
            ('ca.crt', 'ca.key', 'server.crt', 'server.key', 'client.crt', 'client.key'),
            'forwarder certificates',
        )

        # the client's files, and a copy of the CA certificate, go to filebeat/certs (staged beside
        #   it, in case it's on another filesystem)
        filebeat_files = {}
        for name in ('client.crt', 'client.key', 'ca.crt'):
            staged = os.path.join(filebeat_staging, name)
            (shutil.copy2 if name == 'ca.crt' else shutil.move)(generated[name], staged)
            filebeat_files[name] = staged
        logstash_files = {name: path for name, path in generated.items() if not name.startswith('client')}

        _replace_with_staged(paths.logstash_certs_dir, logstash_files)
        _replace_with_staged(paths.filebeat_certs_dir, filebeat_files)


def generate_transfer_client_certs(
    paths: AuthPaths,
    out_dir: str,
    openssl: Optional[str] = None,
    temp_dir: Optional[str] = None,
    debug: bool = False,
) -> Tuple[str, str, str]:
    """Generate a new forwarder client key/certificate in out_dir, signed by the existing CA in
    logstash/certs, for sending to a sensor. Returns (ca.crt, client.crt, client.key).
    """
    openssl_self_signed_keygen(
        openssl=openssl,
        outdir=out_dir,
        existing_ca_key=os.path.join(paths.logstash_certs_dir, 'ca.key'),
        existing_ca_crt=os.path.join(paths.logstash_certs_dir, 'ca.crt'),
        ca_prefix=None,
        server_prefix=None,
        client_prefix='client',
        clients=1,
        temp_dir=_keygen_temp_dir(temp_dir),
        debug=debug,
    )
    client_ca_crt = os.path.join(out_dir, 'ca.crt')
    client_crt = os.path.join(out_dir, 'client.crt')
    client_key = os.path.join(out_dir, 'client.key')
    shutil.copyfile(os.path.join(paths.logstash_certs_dir, 'ca.crt'), client_ca_crt)
    if not all(os.path.isfile(x) for x in (client_ca_crt, client_crt, client_key)):
        raise RuntimeError('Unable to generate client key/crt')
    return client_ca_crt, client_crt, client_key


###################################################################################################
# tx-rx-secure.sh (croc) for moving client certificates between Malcolm and a sensor


def find_tx_rx_script(malcolm_path: str, platform_name: Optional[str] = None) -> Optional[str]:
    """Path of tx-rx-secure.sh, or None if it (or croc) isn't available or this is Windows."""
    if (platform_name == PLATFORM_WINDOWS) or not which('croc'):
        return None
    if which('tx-rx-secure.sh'):
        return 'tx-rx-secure.sh'
    for candidate in (
        os.path.join(malcolm_path, 'scripts', 'tx-rx-secure.sh'),
        os.path.join(malcolm_path, 'shared', 'bin', 'tx-rx-secure.sh'),
        '/usr/local/bin/tx-rx-secure.sh',
        '/usr/bin/tx-rx-secure.sh',
    ):
        if os.path.isfile(candidate):
            return candidate
    return None


def install_received_client_certs(paths: AuthPaths, received_dir: str) -> List[str]:
    """Put client certificates received from Malcolm (into received_dir) into filebeat/certs.

    All three files (ca.crt, client.crt, client.key) must have arrived and be non-empty, or nothing
    changes and RuntimeError says what's missing; then they replace the ones there. Returns the
    paths written.
    """
    received = {name: os.path.join(received_dir, name) for name in ('ca.crt', 'client.crt', 'client.key')}
    missing = [name for name, path in received.items() if not _nonempty(path)]
    if missing:
        raise RuntimeError(f'The client certificates were not all received ({", ".join(missing)} missing or empty)')
    os.makedirs(paths.filebeat_certs_dir, exist_ok=True)
    with _staging_dir(paths.filebeat_certs_dir, 'certs') as staging:
        staged = {}
        for name, path in received.items():
            staged[name] = os.path.join(staging, name)
            shutil.copyfile(path, staged[name])
        os.chmod(staged['client.key'], stat.S_IRUSR | stat.S_IWUSR)
        return _replace_with_staged(paths.filebeat_certs_dir, staged, None)


def write_curlrc(curlrc_file: str, username: str, password: str, ssl_verify: bool = False) -> None:
    """Write a curl config file holding OpenSearch/Elasticsearch credentials (mode 0600)."""
    with open(curlrc_file, 'w') as f:
        f.write(f'user: "{EscapeForCurl(username)}:{EscapeForCurl(password)}"\n')
        if not ssl_verify:
            f.write('insecure\n')
    os.chmod(curlrc_file, FILE_MODE_SECRET)


def read_curlrc(curlrc_file: str) -> Tuple[str, str, bool]:
    """(username, password, ssl_verify) from a curl config file written by write_curlrc
    (("", "", False) if it's missing or empty)."""
    if not os.path.isfile(curlrc_file):
        return '', '', False
    parsed = ParseCurlFile(curlrc_file)
    if not parsed.get('user'):
        return '', '', False
    return parsed['user'], (parsed.get('password') or ''), ('insecure' not in parsed)


def check_opensearch_connection(
    url: str, username: str, password: str, ssl_verify: bool, timeout: float = 15
) -> Tuple[bool, str]:
    """Try logging in to a remote OpenSearch/Elasticsearch: (succeeded, what happened)."""
    from scripts.malcolm_common import test_http_connection

    if not url:
        return False, "No URL is set"
    try:
        status, message = test_http_connection(
            url=url,
            username=username or None,
            password=password or None,
            ssl_verify=bool(ssl_verify),
            timeout=timeout,
        )
    except Exception as e:
        return False, f"Error: {e}"
    if status == 200:
        return True, f"Connected to {url} ({status} {message})"
    if status in (401, 403):
        return False, f"{url} refused the username and password ({status} {message})"
    return False, f"Couldn't connect to {url} ({status} {message})"


def clear_curlrc(curlrc_file: str) -> None:
    """Replace a curl config file with an empty one (mode 0600)."""
    try:
        os.remove(curlrc_file)
    except Exception:
        pass
    touch(curlrc_file)
    os.chmod(curlrc_file, FILE_MODE_SECRET)


def generate_local_opensearch_credentials(paths: AuthPaths) -> None:
    """(Re)generate the internal account Malcolm's services use for its local OpenSearch."""
    write_curlrc(paths.opensearch_curlrc('primary'), 'malcolm_internal', random_secret(36), ssl_verify=False)


###################################################################################################
# internal passwords for Malcolm's own services


@dataclass(frozen=True)
class InternalSecret:
    env_file: str
    key: str
    length: int
    alphabet: str = PASSWORD_ALPHABET


INTERNAL_SECRETS: Dict[str, Tuple[InternalSecret, ...]] = {
    'netbox': (
        InternalSecret('postgres.env', 'POSTGRES_NETBOX_PASSWORD', 24),
        InternalSecret('netbox-secret.env', 'SECRET_KEY', 50, API_KEY_ALPHABET),
        InternalSecret('netbox-secret.env', 'SUPERUSER_PASSWORD', 24),
        InternalSecret('netbox-secret.env', 'SUPERUSER_API_TOKEN', 40),
    ),
    'keycloakdb': (InternalSecret('postgres.env', 'POSTGRES_KEYCLOAK_PASSWORD', 24),),
    'postgres': (InternalSecret('postgres.env', 'POSTGRES_PASSWORD', 24),),
    'valkey': (InternalSecret('valkey.env', 'VALKEY_PASSWORD', 24),),
}

# Variables checked before overwriting, because new passwords lock Malcolm out of a populated
#   database (cisagov/Malcolm#565). DB_PASSWORD is only checked: older installs may still have it.
#   Valkey has no check; its data doesn't outlive the password.
_INTERNAL_SECRET_GUARDS: Dict[str, Dict[str, Tuple[str, ...]]] = {
    'netbox': {
        'postgres.env': ('POSTGRES_NETBOX_PASSWORD', 'DB_PASSWORD'),
        'netbox-secret.env': ('SECRET_KEY', 'SUPERUSER_PASSWORD', 'SUPERUSER_API_TOKEN'),
    },
    'keycloakdb': {'postgres.env': ('POSTGRES_KEYCLOAK_PASSWORD',)},
    'postgres': {'postgres.env': ('POSTGRES_PASSWORD',)},
}


def _env_values(env_file: str) -> Dict[str, Any]:
    if not os.path.isfile(env_file):
        return {}
    if not (dotenv_lib := DotEnvDynamic()):
        raise ImportError('Could not dynamically import dotenv library')
    return dict(dotenv_lib.dotenv_values(env_file))


def _is_placeholder(kind: str, key: str, value: str) -> bool:
    # the templates use runs of x's; NetBox's superuser password used to default to "admin"
    if all(c in 'xX' for c in value):
        return True
    return (kind == 'netbox') and (key == 'SUPERUSER_PASSWORD') and (value == 'admin')


def existing_internal_secrets(paths: AuthPaths, kind: str) -> List[str]:
    """The guarded variables for kind that already hold real (non-placeholder) passwords,
    as "file:VARIABLE" strings. Empty if it's safe to generate new ones."""
    found = []
    for env_file, keys in _INTERNAL_SECRET_GUARDS.get(kind, {}).items():
        values = _env_values(paths.env_file(env_file))
        for key in keys:
            if (value := values.get(key)) and not _is_placeholder(kind, key, value):
                found.append(f'{env_file}:{key}')
    return found


def internal_secrets_unset(paths: AuthPaths, kind: str) -> bool:
    """True if none of kind's generated passwords has been set yet (each is missing, blank, or a
    template placeholder), so generating them can't lock Malcolm out of anything."""
    if kind not in INTERNAL_SECRETS:
        raise ValueError(f'unknown internal secret type "{kind}"')
    for spec in INTERNAL_SECRETS[kind]:
        value = _env_values(paths.env_file(spec.env_file)).get(spec.key)
        if value and not _is_placeholder(kind, spec.key, value):
            return False
    return True


def generate_internal_secrets(paths: AuthPaths, kind: str) -> None:
    """Write new random internal passwords for kind (netbox, keycloakdb, postgres or valkey).

    This overwrites without checking; see existing_internal_secrets. Raises RuntimeError if the
    .env files can't be written.
    """
    if kind not in INTERNAL_SECRETS:
        raise ValueError(f'unknown internal secret type "{kind}"')
    if not UpdateEnvFiles(
        [
            EnvValue(True, paths.env_file(s.env_file), s.key, random_secret(s.length, s.alphabet))
            for s in INTERNAL_SECRETS[kind]
        ],
        FILE_MODE_SECRET,
    ):
        raise RuntimeError(f'Unable to write internal passwords for {kind}')


###################################################################################################
# standalone Hedgehog (no log forwarding)


def prepare_standalone_hedgehog(paths: AuthPaths) -> None:
    """Create the startup placeholders for a Hedgehog configured without forwarding.

    A standalone sensor doesn't use any of these; they only satisfy startup checks. Existing
    certificates and OpenSearch credentials are left as they are.
    """
    cert_path = Path(paths.filebeat_certs_dir)
    cert_path.mkdir(parents=True, exist_ok=True)
    for filename in ('ca.crt', 'client.crt', 'client.key'):
        path = cert_path / filename
        try:
            path.touch(mode=0o600, exist_ok=False)
        except FileExistsError:
            if not path.is_file():
                raise

    # startup requires a username and password in .opensearch.primary.curlrc
    curlrc = paths.opensearch_curlrc('primary')
    if not ParseCurlFile(curlrc)['user']:
        write_curlrc(curlrc, 'standalone', secrets.token_urlsafe(24), ssl_verify=False)

    if not UpdateEnvFiles(
        [
            EnvValue(True, paths.env_file('filebeat.env'), 'FILEBEAT_MAIN_LOGS', 'false'),
            EnvValue(True, paths.env_file('opensearch.env'), 'OPENSEARCH_URL', ''),
        ]
    ):
        raise RuntimeError('Unable to update standalone Hedgehog configuration')


def standalone_hedgehog_pending(paths: AuthPaths) -> bool:
    """Whether prepare_standalone_hedgehog has anything left to do: a client certificate file or
    the primary curlrc's username is missing, or the .env files still forward logs or name an
    OpenSearch URL."""
    for filename in ('ca.crt', 'client.crt', 'client.key'):
        if not os.path.isfile(os.path.join(paths.filebeat_certs_dir, filename)):
            return True
    curlrc = paths.opensearch_curlrc('primary')
    if not (os.path.isfile(curlrc) and ParseCurlFile(curlrc)['user']):
        return True
    forwarding = str(_env_values(paths.env_file('filebeat.env')).get('FILEBEAT_MAIN_LOGS', '')).lower() != 'false'
    return forwarding or bool(_env_values(paths.env_file('opensearch.env')).get('OPENSEARCH_URL'))


###################################################################################################
# OpenSearch keystore, written by running the service's keystore tool in a temporary container


@dataclass
class ComposeContext:
    """What the keystore functions need to know about the Malcolm deployment."""

    malcolm_path: str
    config_dir: str
    compose_file: str
    compose_profile: str
    # e.g., ('docker', 'compose'), ('podman', 'compose') or 'docker-compose' (flattened by run_process)
    compose_bin: Any
    docker_bin: str
    # the parsed compose file, used to find the keystore's bind mount
    compose_yaml: Optional[dict]
    # TMPDIR for compose commands, or None to leave the environment's alone
    tmp_dir: Optional[str] = None
    debug: bool = False

    def env(self) -> Dict[str, str]:
        os_env = os.environ.copy()
        if self.tmp_dir:
            os_env['TMPDIR'] = self.tmp_dir
        return os_env


def service_running(ctx: ComposeContext, service: str) -> bool:
    """Whether service has a running container in this deployment."""
    err, out = run_process(
        [ctx.compose_bin, '--profile', ctx.compose_profile, '-f', ctx.compose_file, 'ps', '-q', service],
        env=ctx.env(),
        stderr=False,
        debug=ctx.debug,
    )
    return (err == 0) and any(x for x in out)


def service_image_name(ctx: ComposeContext, service: str) -> Optional[str]:
    """The image the compose file names for one of Malcolm's services (e.g., opensearch), or None."""
    # "grep" the image out of the service's image: value in the compose file
    try:
        with open(ctx.compose_file, 'r') as f:
            image_lines = [x for x in f.readlines() if f'image: ghcr.io/idaholab/malcolm/{service}' in x]
    except OSError:
        return None
    if (len(image_lines) > 0) and (len(image_lines[0]) > 0):
        image_line_values = image_lines[0].split()
        if len(image_line_values) > 1:
            return image_line_values[1]
    return None


def service_image_available(ctx: ComposeContext, service: str) -> bool:
    """Whether the service's image is already on this host (keystore_op would otherwise make the
    container runtime pull it)."""
    if not (image := service_image_name(ctx, service)):
        return False
    err, _ = run_process([ctx.docker_bin, 'image', 'inspect', image], env=ctx.env(), stdout=False, stderr=False)
    return err == 0


def keystore_op(ctx: ComposeContext, service: str, drop_priv: bool = False, *keystore_args, **run_process_kwargs):
    """Run <service>-keystore (e.g., opensearch-keystore) with keystore_args.

    The command always runs in a temporary container from the image named in the compose file, with
    the host directory holding the keystore bind-mounted as the service's config directory, so the
    host file is what gets changed. (Running it in the service's own container with compose exec
    doesn't work: the keystore tool saves by moving a new file over config/<service>.keystore, which
    replaces the symlink to persist/<service>.keystore instead of writing through it, so the change
    stays in the container and the host file is untouched.) A running service only reads its
    keystore when it starts.

    With drop_priv, the container starts as root and docker-uid-gid-setup.sh drops to PUID/PGID;
    otherwise it runs the keystore tool directly as PUID:PGID. run_process_kwargs (e.g., stdin) are
    passed through to run_process; stdin is never shown in debug output, since it's how values are
    added.

    Returns (success, output lines).
    """
    err = -1
    results = []

    # the opensearch containers all follow the same naming pattern for these executables
    keystore_bin_proc = f"/usr/share/{service}/bin/{service}-keystore"
    uid_gid = GetUidGidFromEnv(ctx.config_dir)

    # if we're using docker-uid-gid-setup.sh to drop privileges as we spin up a container
    docker_uid_gid_setup = "/usr/local/bin/docker-uid-gid-setup.sh"

    # find where the keystore file is bind-mounted into the service container (once and only
    # once). the bind mount needs to exist in the compose file and the local directory containing
    # the keystore file needs to exist (although the file itself might not yet).
    local_keystore = None
    local_keystore_dir = None
    local_keystore_pre_exists = False
    compose_file_keystore = f"/usr/share/{service}/config/persist/{service}.keystore"
    volume_keystore = f"/usr/share/{service}/config/{service}.keystore"
    volume_keystore_dir = os.path.dirname(volume_keystore)
    uses_stdin = bool(run_process_kwargs.get('stdin'))
    run_process_kwargs['redact_stdin'] = True

    try:
        local_keystore = LocalPathForContainerBindMount(
            service,
            ctx.compose_yaml,
            compose_file_keystore,
            ctx.malcolm_path,
        )
        if local_keystore:
            local_keystore = os.path.realpath(local_keystore)
            local_keystore_dir = os.path.dirname(local_keystore)

        if (local_keystore is not None) and os.path.isdir(local_keystore_dir):
            local_keystore_pre_exists = os.path.isfile(local_keystore)

            service_image = service_image_name(ctx, service)

            if service_image is None:
                raise Exception(f'Unable to identify docker image for {service} in {ctx.compose_file}')

            docker_cmd = [
                ctx.docker_bin,
                'run',
                # remove the container when complete
                '--rm',
                # if using podman, use --userns keep-id
                ['--userns', 'keep-id'] if ctx.docker_bin.startswith('podman') else '',
                # if using stdin, indicate the container is "interactive", else noop
                '-i' if uses_stdin else '',
                # if     drop_priv, docker-uid-gid-setup.sh drops privileges for the correct UID/GID
                # if NOT drop_priv, enter with the keystore executable directly
                '--entrypoint',
                docker_uid_gid_setup if drop_priv else keystore_bin_proc,
                '--env',
                f'PUID={uid_gid["PUID"]}',
                '--env',
                f'DEFAULT_UID={uid_gid["PUID"]}',
                '--env',
                f'PGID={uid_gid["PGID"]}',
                '--env',
                f'DEFAULT_GID={uid_gid["PGID"]}',
                '--env',
                f'PUSER_CHOWN={volume_keystore_dir}',
                # rw bind mount the local directory to contain the keystore file to the container directory
                '-v',
                f'{local_keystore_dir}:{volume_keystore_dir}:rw',
                # the work directory in the container is the directory to contain the keystore file
                '-w',
                volume_keystore_dir,
                # if     drop_priv, execute as root, as docker-uid-gid-setup.sh will drop privileges for us
                # if NOT drop_priv, execute as UID:GID in the compose file
                '-u',
                'root' if drop_priv else f'{uid_gid["PUID"]}:{uid_gid["PGID"]}',
                service_image,
            ]

            if drop_priv:
                # the keystore executable (docker-uid-gid-setup.sh was the entrypoint)
                docker_cmd.append(keystore_bin_proc)

            if keystore_args:
                docker_cmd.extend(list(keystore_args))

            docker_cmd[:] = [x for x in docker_cmd if x]

            err, results = run_process(docker_cmd, env=ctx.env(), debug=ctx.debug, **run_process_kwargs)
            if (err != 0) or (not os.path.isfile(local_keystore)):
                raise Exception(f'Error processing command {service} keystore: {results}')

        else:
            raise Exception(f'Unable to identify a unique keystore file bind mount for {service} in {ctx.compose_file}')

    except Exception as e:
        if err == 0:
            err = -1

        if keystore_args and (str(keystore_args[0]).lower() == 'create') and local_keystore_pre_exists:
            # don't be so whiny if the "create" failed just because it already existed
            logging.info(e)
        else:
            logging.warning(e)

    return (err == 0), results


EMAIL_SENDER_REGEX = re.compile(r'^[A-Za-z0-9_-]+$')


def valid_email_sender(sender: str) -> bool:
    """An OpenSearch Alerting email sender name (it becomes part of the keystore setting names)."""
    return isinstance(sender, str) and bool(EMAIL_SENDER_REGEX.match(sender))


# what a keystore setting name looks like (keystore list output also has warnings and container chatter)
_KEYSTORE_SETTING_REGEX = re.compile(r'^[A-Za-z0-9_][A-Za-z0-9_.\-]*$')


def keystore_settings(ctx: ComposeContext, service: str = 'opensearch') -> Tuple[bool, List[str]]:
    """List the settings in the service's keystore (keystore.seed excluded): (success, names)."""
    success, results = keystore_op(ctx, service, True, 'list')
    names = [x.strip() for x in results if x and _KEYSTORE_SETTING_REGEX.match(x.strip())]
    return success, [x for x in names if x != 'keystore.seed']


def store_email_sender_credentials(
    ctx: ComposeContext,
    sender: str,
    username: str,
    password: str,
) -> Tuple[bool, List[str]]:
    """Store an OpenSearch Alerting email sender account in the OpenSearch keystore.

    Creates the keystore if needed and replaces any previous values for this sender. A running
    OpenSearch uses the new values after it restarts. Returns (success, the keystore's settings).
    """
    username_key = f'plugins.alerting.destination.email.{sender}.username'
    password_key = f'plugins.alerting.destination.email.{sender}.password'

    keystore_op(ctx, 'opensearch', True, 'create', stdin='N')
    _, existing = keystore_settings(ctx)
    for key, value in ((username_key, username), (password_key, password)):
        if key in existing:
            keystore_op(ctx, 'opensearch', True, 'remove', key)
        keystore_op(ctx, 'opensearch', True, 'add', key, '--stdin', stdin=value)
    success, names = keystore_settings(ctx)
    return (success and (username_key in names) and (password_key in names)), names
