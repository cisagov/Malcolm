#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Tests for scripts/malcolm_auth.py, the auth setup operations shared by control.py and the installer."""

import base64
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from unittest import mock

from scripts import malcolm_auth
from scripts.malcolm_auth import (
    API_KEY_ALPHABET,
    AuthPaths,
    ComposeContext,
    INTERNAL_SECRETS,
    PASSWORD_ALPHABET,
    clear_curlrc,
    existing_internal_secrets,
    find_tx_rx_script,
    generate_forwarder_certs,
    generate_internal_secrets,
    generate_local_opensearch_credentials,
    generate_transfer_client_certs,
    generate_web_certs,
    install_received_client_certs,
    keystore_op,
    keystore_settings,
    prepare_standalone_hedgehog,
    random_crypt_salt,
    read_curlrc,
    replace_htpasswd_user,
    service_running,
    set_admin_credentials,
    sha512_crypt,
    store_email_sender_credentials,
    valid_admin_password,
    valid_admin_username,
    valid_netbox_token,
    valid_opensearch_username,
    write_curlrc,
    write_ldap_conf_template,
)
from scripts.malcolm_constants import PLATFORM_WINDOWS
from scripts.malcolm_utils import flatten, ParseCurlFile

try:
    from dotenv import dotenv_values
except ImportError:  # pragma: no cover
    dotenv_values = None


def _mode(path):
    return stat.S_IMODE(os.stat(path).st_mode)


def _openssl_supports_passwd_6():
    if not shutil.which('openssl'):
        return False
    try:
        out = subprocess.run(
            ['openssl', 'passwd', '-6', '-salt', 'abcdefgh', 'x'], capture_output=True, text=True, timeout=10
        )
        return (out.returncode == 0) and out.stdout.startswith('$6$')
    except Exception:
        return False


class AuthTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.malcolm_path = self._tmp.name
        self.config_dir = os.path.join(self.malcolm_path, 'config')
        for d in (self.config_dir, os.path.join(self.malcolm_path, 'nginx'), os.path.join(self.malcolm_path, 'htadmin')):
            os.makedirs(d)
        self.paths = AuthPaths(malcolm_path=self.malcolm_path, config_dir=self.config_dir)

    def tearDown(self):
        self._tmp.cleanup()

    def write(self, path, text):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'w') as f:
            f.write(text)

    def read(self, path):
        with open(path) as f:
            return f.read()


class TestSha512Crypt(unittest.TestCase):
    # vectors from Drepper's "Unix crypt using SHA-256 and SHA-512" specification
    SPEC_VECTORS = (
        ('Hello world!', 'saltstring', 5000,
         '$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1'),
        ('Hello world!', 'saltstringsaltstring', 10000,
         '$6$rounds=10000$saltstringsaltst$OW1/O6BYHV6BcXZu8QVeXbDWra3Oeqh0sbHbbMCVNSnCM/UrjmM0Dp8vOuZeHBy/YTBmSK6H9qs/y3RnOaw5v.'),
        ('This is just a test', 'toolongsaltstring', 5000,
         '$6$toolongsaltstrin$lQ8jolhgVRVhY4b5pZKaysCLi0QBxGoNeKQzQ3glMhwllF7oGDZxUhx1yxdYcz/e1JSbq3y6JMxxl8audkUEm0'),
        ('a very much longer text to encrypt.  This one even stretches over morethan one line.', 'anotherlongsaltstring', 1400,
         '$6$rounds=1400$anotherlongsalts$POfYwTEok97VWcjxIiSOjiykti.o/pQs.wPvMxQ6Fm7I6IoYN3CmLs66x9t0oSwbtEW7o7UmJEiDwGqd8p4ur1'),
        ('we have a short salt string but not a short password', 'short', 77777,
         '$6$rounds=77777$short$WuQyW2YR.hBNpjjRhpYD/ifIw05xdfeEyQoMxIXbkvr0gge1a1x3yRULJ5CCaUeOxFmtlcGZelFl5CxtgfiAc0'),
        ('a short string', 'asaltof16chars..', 123456,
         '$6$rounds=123456$asaltof16chars..$BtCwjqMJGx5hrJhZywWvt0RLE8uZ4oPwcelCjmw2kSYu.Ec6ycULevoBK25fs2xXgMNrCzIMVcgEJAstJeonj1'),
        ('the minimum number is still observed', 'roundstoolow', 10,
         '$6$rounds=1000$roundstoolow$kUMsbe306n21p9R.FRkW3IGn.S9NPN0x50YhH1xhLsPuWGsUSklZt58jaTfF4ZEQpyUNGc0dqbpBYYBaHHrsX.'),
    )  # fmt: skip

    def test_spec_vectors(self):
        for password, salt, rounds, expected in self.SPEC_VECTORS:
            with self.subTest(salt=salt, rounds=rounds):
                self.assertEqual(sha512_crypt(password, salt, rounds=rounds), expected)

    def test_matches_openssl_3_output(self):
        # produced by `echo -n whatever | openssl passwd -6 -stdin` with OpenSSL 4.1.1 on macOS
        self.assertEqual(
            sha512_crypt('whatever', 'zUquWL02hsZbLBcb'),
            '$6$zUquWL02hsZbLBcb$eSTWdZchPIIqnS248LO4sTmRse8LjyAyS5UDH28PUHVvsgBqDkjdPBGvgUscRJb69r1PmLuyj/WCXrq9idr9/0',
        )

    @unittest.skipUnless(_openssl_supports_passwd_6(), 'openssl passwd -6 not available')
    def test_matches_local_openssl(self):
        for password in ('M@lc0lm', 'with spaces and ünïcödé', 'x' * 100):
            with self.subTest(password=password):
                out = subprocess.run(
                    ['openssl', 'passwd', '-6', '-salt', 'abcdEFGH12345678', '-stdin'],
                    input=password,
                    capture_output=True,
                    text=True,
                    check=True,
                )
                self.assertEqual(sha512_crypt(password, 'abcdEFGH12345678'), out.stdout.strip())

    def test_random_salt(self):
        h1 = sha512_crypt('password')
        h2 = sha512_crypt('password')
        self.assertNotEqual(h1, h2)
        _, scheme, salt, digest = h1.split('$')
        self.assertEqual(scheme, '6')
        self.assertEqual(len(salt), 16)
        self.assertEqual(len(digest), 86)
        # the salt alone reproduces the hash
        self.assertEqual(sha512_crypt('password', salt), h1)
        self.assertEqual(len(random_crypt_salt()), 16)

    def test_salt_with_dollar_rejected(self):
        with self.assertRaises(ValueError):
            sha512_crypt('password', 'bad$salt')


class TestValidators(unittest.TestCase):
    def test_admin_username(self):
        self.assertTrue(valid_admin_username('analyst'))
        self.assertTrue(valid_admin_username('a.b-c_d'))
        for bad in ('abc', '1user', 'user name', 'x' * 33, '', None):
            with self.subTest(bad=bad):
                self.assertFalse(valid_admin_username(bad))

    def test_admin_password(self):
        self.assertTrue(valid_admin_password('12345678'))
        self.assertFalse(valid_admin_password('1234567'))
        self.assertFalse(valid_admin_password('x' * 129))

    def test_opensearch_username(self):
        self.assertTrue(valid_opensearch_username('sensor'))
        self.assertFalse(valid_opensearch_username(''))
        self.assertFalse(valid_opensearch_username('a:b'))

    def test_netbox_token(self):
        self.assertTrue(valid_netbox_token('0123456789abcdef0123456789abcdef01234567'))
        self.assertFalse(valid_netbox_token('0123456789abcdef'))
        self.assertFalse(valid_netbox_token('g' * 40))


@unittest.skipIf(dotenv_values is None, 'python-dotenv not available')
class TestAdminCredentials(AuthTestCase):
    def test_new_account_from_password(self):
        set_admin_credentials(self.paths, 'analyst', password='M@lc0lm!')

        env = dotenv_values(self.paths.auth_env)
        self.assertEqual(env['MALCOLM_USERNAME'], 'analyst')
        crypt_hash = base64.b64decode(env['MALCOLM_PASSWORD']).decode()
        self.assertTrue(crypt_hash.startswith('$6$'))
        self.assertEqual(sha512_crypt('M@lc0lm!', crypt_hash.split('$')[2]), crypt_hash)
        self.assertEqual(_mode(self.paths.auth_env), 0o600)

        self.assertEqual(self.read(self.paths.htpasswd), f'analyst:{crypt_hash}\n')
        self.assertEqual(_mode(self.paths.htpasswd), 0o640)
        self.assertTrue(os.path.isfile(self.paths.htadmin_metadata))

    def test_other_users_kept_and_admin_replaced(self):
        self.write(self.paths.htpasswd, 'sensor:$2y$12$aaaa\nanalyst:$2y$12$old\nseth:$2y$12$bbbb')
        os.chmod(self.paths.htpasswd, 0o644)
        set_admin_credentials(self.paths, 'analyst', password_hash='$6$salt$hash')
        self.assertEqual(
            self.read(self.paths.htpasswd),
            'sensor:$2y$12$aaaa\nseth:$2y$12$bbbb\nanalyst:$6$salt$hash\n',
        )
        # an existing file keeps its mode
        self.assertEqual(_mode(self.paths.htpasswd), 0o644)

    def test_username_change_removes_previous_admin(self):
        set_admin_credentials(self.paths, 'analyst', password_hash='$6$a$one')
        replace_htpasswd_user(self.paths.htpasswd, 'sensor', '$2y$12$cccc')
        set_admin_credentials(self.paths, 'administrator', password_hash='$6$b$two')
        self.assertEqual(self.read(self.paths.htpasswd), 'sensor:$2y$12$cccc\nadministrator:$6$b$two\n')
        self.assertEqual(dotenv_values(self.paths.auth_env)['MALCOLM_USERNAME'], 'administrator')

    def test_separate_htpasswd_hash(self):
        set_admin_credentials(self.paths, 'maltest', password_hash='$1$eL6r6.9S$x', htpasswd_hash='$2y$05$y')
        env = dotenv_values(self.paths.auth_env)
        self.assertEqual(base64.b64decode(env['MALCOLM_PASSWORD']).decode(), '$1$eL6r6.9S$x')
        self.assertEqual(self.read(self.paths.htpasswd), 'maltest:$2y$05$y\n')

    def test_missing_password_or_username(self):
        with self.assertRaises(ValueError):
            set_admin_credentials(self.paths, 'analyst')
        with self.assertRaises(ValueError):
            set_admin_credentials(self.paths, '', password='M@lc0lm!')
        self.assertFalse(os.path.exists(self.paths.htpasswd))


@unittest.skipIf(dotenv_values is None, 'python-dotenv not available')
class TestInternalSecrets(AuthTestCase):
    def test_generate_each_kind(self):
        for kind, specs in INTERNAL_SECRETS.items():
            with self.subTest(kind=kind):
                generate_internal_secrets(self.paths, kind)
                for spec in specs:
                    path = self.paths.env_file(spec.env_file)
                    value = dotenv_values(path)[spec.key]
                    self.assertEqual(len(value), spec.length)
                    self.assertTrue(set(value) <= set(spec.alphabet))
                    self.assertEqual(_mode(path), 0o600)

    def test_netbox_secret_key_alphabet(self):
        spec = {s.key: s for s in INTERNAL_SECRETS['netbox']}
        self.assertEqual(spec['SECRET_KEY'].alphabet, API_KEY_ALPHABET)
        self.assertEqual(spec['SUPERUSER_PASSWORD'].alphabet, PASSWORD_ALPHABET)

    def test_regenerate_changes_values(self):
        generate_internal_secrets(self.paths, 'postgres')
        first = dotenv_values(self.paths.env_file('postgres.env'))['POSTGRES_PASSWORD']
        generate_internal_secrets(self.paths, 'postgres')
        self.assertNotEqual(first, dotenv_values(self.paths.env_file('postgres.env'))['POSTGRES_PASSWORD'])

    def test_placeholders_are_not_existing_passwords(self):
        self.write(
            self.paths.env_file('postgres.env'),
            'POSTGRES_PASSWORD=xxxxxxxxxxxxxxxx\nPOSTGRES_NETBOX_PASSWORD=xxxxxxxxxxxxxxxx\nPOSTGRES_KEYCLOAK_PASSWORD=XXXX\n',
        )
        self.write(
            self.paths.env_file('netbox-secret.env'),
            'SECRET_KEY=xxxxxxxxxx\nSUPERUSER_API_TOKEN=xxxxxxxx\nSUPERUSER_PASSWORD=admin\n',
        )
        for kind in ('netbox', 'keycloakdb', 'postgres'):
            with self.subTest(kind=kind):
                self.assertEqual(existing_internal_secrets(self.paths, kind), [])

    def test_missing_files_are_not_existing_passwords(self):
        self.assertEqual(existing_internal_secrets(self.paths, 'netbox'), [])

    def test_real_passwords_found(self):
        self.write(self.paths.env_file('postgres.env'), 'POSTGRES_PASSWORD=realpassword\nDB_PASSWORD=legacy\n')
        self.write(self.paths.env_file('netbox-secret.env'), 'SUPERUSER_PASSWORD=notadmin\n')
        self.assertEqual(existing_internal_secrets(self.paths, 'postgres'), ['postgres.env:POSTGRES_PASSWORD'])
        self.assertEqual(
            existing_internal_secrets(self.paths, 'netbox'),
            ['postgres.env:DB_PASSWORD', 'netbox-secret.env:SUPERUSER_PASSWORD'],
        )

    def test_admin_placeholder_only_applies_to_netbox_superuser(self):
        self.write(self.paths.env_file('postgres.env'), 'POSTGRES_PASSWORD=admin\n')
        self.assertEqual(existing_internal_secrets(self.paths, 'postgres'), ['postgres.env:POSTGRES_PASSWORD'])

    def test_valkey_is_unguarded(self):
        generate_internal_secrets(self.paths, 'valkey')
        self.assertEqual(existing_internal_secrets(self.paths, 'valkey'), [])

    def test_unknown_kind(self):
        with self.assertRaises(ValueError):
            generate_internal_secrets(self.paths, 'nope')


class TestCurlrc(AuthTestCase):
    def test_roundtrip_with_special_characters(self):
        path = self.paths.opensearch_curlrc('secondary')
        write_curlrc(path, 'sensor', 'p@ss"word\\with:colon', ssl_verify=False)
        parsed = ParseCurlFile(path)
        self.assertEqual(parsed['user'], 'sensor')
        self.assertEqual(parsed['password'], 'p@ss"word\\with:colon')
        self.assertIn('insecure', parsed)
        self.assertEqual(_mode(path), 0o600)

    def test_ssl_verify_omits_insecure(self):
        path = self.paths.opensearch_curlrc('primary')
        write_curlrc(path, 'sensor', 'password', ssl_verify=True)
        self.assertNotIn('insecure', self.read(path))

    def test_clear(self):
        path = self.paths.opensearch_curlrc('primary')
        write_curlrc(path, 'sensor', 'password')
        clear_curlrc(path)
        self.assertEqual(self.read(path), '')
        self.assertEqual(_mode(path), 0o600)

    def test_local_opensearch_credentials(self):
        generate_local_opensearch_credentials(self.paths)
        parsed = ParseCurlFile(self.paths.opensearch_curlrc('primary'))
        self.assertEqual(parsed['user'], 'malcolm_internal')
        self.assertEqual(len(parsed['password']), 36)
        self.assertIn('insecure', parsed)


class TestLdapTemplate(AuthTestCase):
    def test_winldap_ldaps(self):
        write_ldap_conf_template(self.paths.ldap_conf, 'winldap', start_tls=False)
        text = self.read(self.paths.ldap_conf)
        self.assertIn('url "ldaps://ds.example.com:3269/DC=example,DC=com?sAMAccountName?sub?(objectClass=person)";', text)
        self.assertIn('group_attribute member;', text)
        self.assertIn('group_attribute_is_dn on;', text)
        self.assertEqual(_mode(self.paths.ldap_conf), 0o644)

    def test_openldap_starttls(self):
        write_ldap_conf_template(self.paths.ldap_conf, 'openldap', start_tls=True)
        text = self.read(self.paths.ldap_conf)
        self.assertIn('url "ldap://ds.example.com:3268/DC=example,DC=com?uid?sub?(objectClass=posixAccount)";', text)
        self.assertIn('group_attribute memberUid;', text)
        self.assertIn('group_attribute_is_dn off;', text)


class TestCertFileHandling(AuthTestCase):
    """The file moves around openssl_self_signed_keygen, with the keygen itself faked."""

    @staticmethod
    def _fake_keygen(names):
        def fake(outdir=None, **kwargs):
            written = []
            for name in names:
                path = os.path.join(outdir, name)
                with open(path, 'w') as f:
                    f.write(name)
                written.append(path)
            return written

        return fake

    def test_web_certs_renamed_and_old_pem_removed(self):
        self.write(os.path.join(self.paths.nginx_certs_dir, 'old.pem'), 'old')
        self.write(os.path.join(self.paths.nginx_certs_dir, 'keep.txt'), 'keep')
        with mock.patch.object(
            malcolm_auth, 'openssl_self_signed_keygen', side_effect=self._fake_keygen(['dhparam.pem', 'server.key', 'server.crt'])
        ):
            written = generate_web_certs(self.paths)
        self.assertEqual(
            sorted(os.listdir(self.paths.nginx_certs_dir)), ['cert.pem', 'dhparam.pem', 'keep.txt', 'key.pem']
        )
        self.assertEqual(sorted(os.path.basename(x) for x in written), ['cert.pem', 'dhparam.pem', 'key.pem'])

    def test_forwarder_certs_split_between_directories(self):
        self.write(os.path.join(self.paths.logstash_certs_dir, 'stale.key'), 'stale')
        self.write(os.path.join(self.paths.filebeat_certs_dir, 'stale.crt'), 'stale')
        with mock.patch.object(
            malcolm_auth,
            'openssl_self_signed_keygen',
            side_effect=self._fake_keygen(['ca.key', 'ca.crt', 'server.key', 'server.crt', 'client.key', 'client.crt']),
        ):
            generate_forwarder_certs(self.paths)
        self.assertEqual(
            sorted(os.listdir(self.paths.logstash_certs_dir)), ['ca.crt', 'ca.key', 'server.crt', 'server.key']
        )
        self.assertEqual(sorted(os.listdir(self.paths.filebeat_certs_dir)), ['ca.crt', 'client.crt', 'client.key'])

    def _existing(self, directory, names):
        for name in names:
            self.write(os.path.join(directory, name), f'old {name}')

    def _assert_unchanged(self, directory, names):
        self.assertEqual(sorted(os.listdir(directory)), sorted(names))
        for name in names:
            self.assertEqual(self.read(os.path.join(directory, name)), f'old {name}')
        # and no staging directory is left beside it
        parent = os.path.dirname(directory)
        self.assertEqual([x for x in os.listdir(parent) if x.startswith('.certs')], [])

    def test_existing_web_certs_survive_a_failure(self):
        existing = ['cert.pem', 'dhparam.pem', 'key.pem']
        self._existing(self.paths.nginx_certs_dir, existing)
        for failure in (dict(return_value=None), dict(side_effect=OSError(28, 'No space left on device'))):
            with mock.patch.object(malcolm_auth, 'openssl_self_signed_keygen', **failure):
                with self.assertRaises((RuntimeError, OSError)):
                    generate_web_certs(self.paths)
            self._assert_unchanged(self.paths.nginx_certs_dir, existing)

    def test_existing_web_certs_survive_an_incomplete_set(self):
        existing = ['cert.pem', 'dhparam.pem', 'key.pem']
        self._existing(self.paths.nginx_certs_dir, existing)
        with mock.patch.object(malcolm_auth, 'openssl_self_signed_keygen', side_effect=self._fake_keygen(['server.key'])):
            with self.assertRaises(RuntimeError):
                generate_web_certs(self.paths)
        self._assert_unchanged(self.paths.nginx_certs_dir, existing)

    def test_existing_forwarder_certs_survive_a_failure(self):
        # the sensors using these keep working
        logstash = ['ca.crt', 'ca.key', 'server.crt', 'server.key']
        filebeat = ['ca.crt', 'client.crt', 'client.key']
        self._existing(self.paths.logstash_certs_dir, logstash)
        self._existing(self.paths.filebeat_certs_dir, filebeat)
        for failure in (
            dict(return_value=None),
            dict(side_effect=OSError(28, 'No space left on device')),
            dict(side_effect=self._fake_keygen(['ca.key', 'ca.crt', 'server.key', 'server.crt'])),  # no client
        ):
            with mock.patch.object(malcolm_auth, 'openssl_self_signed_keygen', **failure):
                with self.assertRaises((RuntimeError, OSError)):
                    generate_forwarder_certs(self.paths)
            self._assert_unchanged(self.paths.logstash_certs_dir, logstash)
            self._assert_unchanged(self.paths.filebeat_certs_dir, filebeat)

    def test_received_client_certs_replace_the_set(self):
        self._existing(self.paths.filebeat_certs_dir, ['ca.crt', 'client.crt', 'client.key'])
        with tempfile.TemporaryDirectory() as received:
            for name in ('ca.crt', 'client.crt', 'client.key'):
                self.write(os.path.join(received, name), f'new {name}')
            install_received_client_certs(self.paths, received)
        for name in ('ca.crt', 'client.crt', 'client.key'):
            self.assertEqual(self.read(os.path.join(self.paths.filebeat_certs_dir, name)), f'new {name}')
        self.assertEqual(_mode(os.path.join(self.paths.filebeat_certs_dir, 'client.key')), 0o600)

    def test_incomplete_received_client_certs_change_nothing(self):
        names = ['ca.crt', 'client.crt', 'client.key']
        self._existing(self.paths.filebeat_certs_dir, names)
        with tempfile.TemporaryDirectory() as received:
            self.write(os.path.join(received, 'ca.crt'), 'new ca')
            self.write(os.path.join(received, 'client.crt'), '')  # empty: an interrupted transfer
            with self.assertRaises(RuntimeError):
                install_received_client_certs(self.paths, received)
        self._assert_unchanged(self.paths.filebeat_certs_dir, names)

    def test_missing_openssl_raises(self):
        with mock.patch.object(malcolm_auth, 'openssl_self_signed_keygen', return_value=None):
            with self.assertRaises(RuntimeError):
                generate_web_certs(self.paths)
            with self.assertRaises(RuntimeError):
                generate_forwarder_certs(self.paths)


@unittest.skipUnless(shutil.which('openssl'), 'openssl not available')
class TestForwarderCertsWithOpenssl(AuthTestCase):
    def test_generate_then_issue_transfer_client(self):
        generate_forwarder_certs(self.paths)
        ca_crt = os.path.join(self.paths.logstash_certs_dir, 'ca.crt')
        for name in ('ca.crt', 'client.crt', 'client.key'):
            self.assertTrue(os.path.isfile(os.path.join(self.paths.filebeat_certs_dir, name)))

        with tempfile.TemporaryDirectory() as out_dir:
            client_ca, client_crt, client_key = generate_transfer_client_certs(self.paths, out_dir)
            self.assertEqual(self.read(client_ca), self.read(ca_crt))
            verify = subprocess.run(
                ['openssl', 'verify', '-CAfile', ca_crt, client_crt], capture_output=True, text=True
            )
            self.assertEqual(verify.returncode, 0, verify.stdout + verify.stderr)
            self.assertTrue(os.path.isfile(client_key))


@unittest.skipIf(dotenv_values is None, 'python-dotenv not available')
class TestStandaloneHedgehog(AuthTestCase):
    def test_placeholders_and_env(self):
        prepare_standalone_hedgehog(self.paths)
        for name in ('ca.crt', 'client.crt', 'client.key'):
            self.assertTrue(os.path.isfile(os.path.join(self.paths.filebeat_certs_dir, name)))
        parsed = ParseCurlFile(self.paths.opensearch_curlrc('primary'))
        self.assertEqual(parsed['user'], 'standalone')
        self.assertTrue(parsed['password'])
        self.assertEqual(dotenv_values(self.paths.env_file('filebeat.env'))['FILEBEAT_MAIN_LOGS'], 'false')
        self.assertEqual(dotenv_values(self.paths.env_file('opensearch.env'))['OPENSEARCH_URL'], '')

    def test_existing_certs_and_credentials_kept(self):
        self.write(os.path.join(self.paths.filebeat_certs_dir, 'client.crt'), 'real cert')
        write_curlrc(self.paths.opensearch_curlrc('primary'), 'sensor', 'secret')
        prepare_standalone_hedgehog(self.paths)
        self.assertEqual(self.read(os.path.join(self.paths.filebeat_certs_dir, 'client.crt')), 'real cert')
        self.assertEqual(ParseCurlFile(self.paths.opensearch_curlrc('primary'))['user'], 'sensor')


class TestTxRxScript(AuthTestCase):
    def test_windows_or_no_croc(self):
        with mock.patch.object(malcolm_auth, 'which', return_value=True):
            self.assertIsNone(find_tx_rx_script(self.malcolm_path, platform_name=PLATFORM_WINDOWS))
        with mock.patch.object(malcolm_auth, 'which', return_value=False):
            self.assertIsNone(find_tx_rx_script(self.malcolm_path, platform_name='Linux'))

    def test_on_path_wins(self):
        with mock.patch.object(malcolm_auth, 'which', return_value=True):
            self.assertEqual(find_tx_rx_script(self.malcolm_path, platform_name='Linux'), 'tx-rx-secure.sh')

    def test_found_in_malcolm_tree(self):
        script = os.path.join(self.malcolm_path, 'shared', 'bin', 'tx-rx-secure.sh')
        self.write(script, '#!/bin/sh\n')
        with mock.patch.object(malcolm_auth, 'which', side_effect=lambda cmd: cmd == 'croc'):
            self.assertEqual(find_tx_rx_script(self.malcolm_path, platform_name='Linux'), script)


class TestKeystoreOp(AuthTestCase):
    def setUp(self):
        super().setUp()
        self.keystore_dir = os.path.join(self.malcolm_path, 'opensearch')
        os.makedirs(self.keystore_dir)
        self.keystore = os.path.join(self.keystore_dir, 'opensearch.keystore')
        self.write(os.path.join(self.config_dir, 'process.env'), 'PUID=1000\nPGID=1000\n')
        self.compose_file = os.path.join(self.malcolm_path, 'docker-compose.yml')
        self.write(
            self.compose_file,
            'services:\n  opensearch:\n    image: ghcr.io/idaholab/malcolm/opensearch:26.12.0\n',
        )
        self.ctx = ComposeContext(
            malcolm_path=self.malcolm_path,
            config_dir=self.config_dir,
            compose_file=self.compose_file,
            compose_profile='malcolm',
            compose_bin=('docker', 'compose'),
            docker_bin='docker',
            compose_yaml={
                'services': {
                    'opensearch': {
                        'volumes': [
                            './opensearch/opensearch.keystore:/usr/share/opensearch/config/persist/opensearch.keystore:rw',
                        ]
                    }
                }
            },
            tmp_dir='/tmp/malcolm-test',
        )
        self.calls = []

    def _fake_run_process(self, command, **kwargs):
        self.calls.append((command, kwargs))
        with open(self.keystore, 'w') as f:
            f.write('keystore')
        return 0, ['ok']

    def test_always_a_temporary_container(self):
        # even with the service running, compose exec would replace the keystore symlink inside
        # the container instead of changing the host file, so it's never used
        with mock.patch.object(malcolm_auth, 'run_process', side_effect=self._fake_run_process):
            success, results = keystore_op(self.ctx, 'opensearch', False, 'list')
        self.assertTrue(success)
        self.assertEqual(results, ['ok'])
        self.assertEqual(len(self.calls), 1)
        command, kwargs = self.calls[0]
        self.assertEqual(command[:3], ['docker', 'run', '--rm'])
        self.assertNotIn('exec', command)
        self.assertNotIn('-i', command)
        self.assertEqual(command[command.index('--entrypoint') + 1], '/usr/share/opensearch/bin/opensearch-keystore')
        self.assertEqual(command[command.index('-u') + 1], '1000:1000')
        self.assertEqual(command[-2:], ['ghcr.io/idaholab/malcolm/opensearch:26.12.0', 'list'])
        self.assertEqual(kwargs['env']['TMPDIR'], '/tmp/malcolm-test')

    def test_drop_priv_and_stdin(self):
        with mock.patch.object(malcolm_auth, 'run_process', side_effect=self._fake_run_process):
            success, _ = keystore_op(self.ctx, 'opensearch', True, 'add', 'k', '--stdin', stdin='secret')
        self.assertTrue(success)
        command, kwargs = self.calls[-1]
        self.assertEqual(command[:4], ['docker', 'run', '--rm', '-i'])
        self.assertIn('ghcr.io/idaholab/malcolm/opensearch:26.12.0', command)
        self.assertEqual(command[command.index('--entrypoint') + 1], '/usr/local/bin/docker-uid-gid-setup.sh')
        self.assertEqual(command[command.index('-u') + 1], 'root')
        self.assertEqual(command[-4:], ['/usr/share/opensearch/bin/opensearch-keystore', 'add', 'k', '--stdin'])
        self.assertIn(f'{os.path.realpath(self.keystore_dir)}:/usr/share/opensearch/config:rw', command)
        # values go in on stdin and never show up in debug output
        self.assertEqual(kwargs['stdin'], 'secret')
        self.assertTrue(kwargs['redact_stdin'])

    def test_podman_keeps_user_namespace(self):
        self.ctx.docker_bin = 'podman'
        with mock.patch.object(malcolm_auth, 'run_process', side_effect=self._fake_run_process):
            keystore_op(self.ctx, 'opensearch', False, 'list')
        command = list(flatten(self.calls[-1][0]))
        self.assertEqual(command[command.index('--userns') + 1], 'keep-id')

    def test_no_bind_mount_fails(self):
        self.ctx.compose_yaml = {'services': {'opensearch': {'volumes': []}}}
        with mock.patch.object(malcolm_auth, 'run_process') as run:
            success, _ = keystore_op(self.ctx, 'opensearch', True, 'list')
        self.assertFalse(success)
        run.assert_not_called()

    def test_no_image_fails(self):
        self.write(self.compose_file, 'services:\n  opensearch:\n    image: example.org/something-else:1\n')
        with mock.patch.object(malcolm_auth, 'run_process') as run:
            success, _ = keystore_op(self.ctx, 'opensearch', True, 'list')
        self.assertFalse(success)
        run.assert_not_called()

    def test_service_running(self):
        with mock.patch.object(malcolm_auth, 'run_process', return_value=(0, ['ed524c75cd93', ''])) as run:
            self.assertTrue(service_running(self.ctx, 'opensearch'))
        self.assertEqual(run.call_args.args[0][-3:], ['ps', '-q', 'opensearch'])
        with mock.patch.object(malcolm_auth, 'run_process', return_value=(0, ['', ''])):
            self.assertFalse(service_running(self.ctx, 'opensearch'))
        with mock.patch.object(malcolm_auth, 'run_process', return_value=(1, ['abc'])):
            self.assertFalse(service_running(self.ctx, 'opensearch'))

    def test_keystore_settings_filters_output(self):
        # container chatter from docker-uid-gid-setup.sh and Java warnings, as seen with Malcolm stopped
        output = [
            'usermod: no changes',
            'uid=1000(opensearch) gid=1000(opensearch) groups=1000(opensearch)',
            'WARNING: A restricted method in java.lang.System has been called',
            'keystore.seed',
            'plugins.alerting.destination.email.sender.password',
            'plugins.alerting.destination.email.sender.username',
            '',
        ]
        with mock.patch.object(malcolm_auth, 'keystore_op', return_value=(True, output)):
            success, names = keystore_settings(self.ctx)
        self.assertTrue(success)
        self.assertEqual(
            names,
            ['plugins.alerting.destination.email.sender.password', 'plugins.alerting.destination.email.sender.username'],
        )


class TestEmailSenderCredentials(unittest.TestCase):
    USER_KEY = 'plugins.alerting.destination.email.alerts.username'
    PASS_KEY = 'plugins.alerting.destination.email.alerts.password'

    def _run(self, existing):
        keystore = set(existing)
        calls = []

        def fake_op(ctx, service, drop_priv, *args, **kwargs):
            calls.append((args, kwargs))
            if args[0] == 'list':
                return True, ['WARNING: x', 'keystore.seed', *sorted(keystore)]
            if args[0] == 'remove':
                keystore.discard(args[1])
            if args[0] == 'add':
                keystore.add(args[1])
            return True, []

        with mock.patch.object(malcolm_auth, 'keystore_op', side_effect=fake_op):
            success, names = store_email_sender_credentials(None, 'alerts', 'user@example.com', 'secret')
        return success, names, calls

    def test_first_time_removes_nothing(self):
        success, names, calls = self._run([])
        self.assertTrue(success)
        self.assertEqual(names, sorted([self.PASS_KEY, self.USER_KEY]))
        self.assertEqual([c[0][0] for c in calls], ['create', 'list', 'add', 'add', 'list'])
        self.assertEqual([c[1]['stdin'] for c in calls if c[0][0] == 'add'], ['user@example.com', 'secret'])

    def test_existing_values_replaced(self):
        success, _, calls = self._run([self.USER_KEY, self.PASS_KEY, 'other.setting'])
        self.assertTrue(success)
        self.assertEqual(
            [c[0][:2] for c in calls if c[0][0] in ('remove', 'add')],
            [('remove', self.USER_KEY), ('add', self.USER_KEY), ('remove', self.PASS_KEY), ('add', self.PASS_KEY)],
        )

    def test_missing_after_add_fails(self):
        def fake_op(ctx, service, drop_priv, *args, **kwargs):
            return True, ['keystore.seed'] if args[0] == 'list' else []

        with mock.patch.object(malcolm_auth, 'keystore_op', side_effect=fake_op):
            success, _ = store_email_sender_credentials(None, 'alerts', 'user', 'secret')
        self.assertFalse(success)


if __name__ == "__main__":
    unittest.main()


class TestCurlrcQuoting(AuthTestCase):
    """Passwords with quotes and backslashes survive being read back and saved again."""

    def test_round_trip(self):
        curlrc = os.path.join(self.malcolm_path, 'test.curlrc')
        for username in ('svc', 'u"ser'):
            for password in ('secret"', '"leading', 'mid"dle', 'back\\slash', 'ends\\', '\\"both', '""', '"', 'with:colon'):
                with self.subTest(username=username, password=password):
                    write_curlrc(curlrc, username, password)
                    for _ in range(3):  # as each save reads the account and writes it back
                        stored_username, stored_password, _ = read_curlrc(curlrc)
                        write_curlrc(curlrc, stored_username, stored_password)
                    self.assertEqual(read_curlrc(curlrc)[:2], (username, password))
