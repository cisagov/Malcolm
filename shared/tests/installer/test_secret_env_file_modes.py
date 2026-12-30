"""Secret .env files (auth.env, postgres.env, *-secret.env, ...) end up owner-only (0600) when the
installer writes the configuration, whether they're new or already existed."""

import os
import shutil
import stat

import pytest

from scripts.installer.core.malcolm_config import MalcolmConfig
from scripts.installer.utils.env_file_utils import staged_env_dir, write_configuration_files
from scripts.malcolm_utils import base64_encode_files_in_dir, is_secret_env_file, secure_secret_env_file

pytestmark = pytest.mark.skipif(os.name == 'nt', reason='POSIX file modes')

REPO_CONFIG_DIR = os.path.join(os.path.dirname(__file__), '..', '..', '..', 'config')


def _mode(path):
    return stat.S_IMODE(os.stat(path).st_mode)


@pytest.fixture
def umask_002():
    # Debian's per-user groups: new files come out group-writable
    old = os.umask(0o002)
    yield
    os.umask(old)


def test_is_secret_env_file():
    for name in (
        'auth.env',
        'keycloak.env',
        'postgres.env',
        'valkey.env',
        'arkime-secret.env',
        'netbox-secret.env',
        'filescan-secret.env',
        'logstash-secret.env',
        '/some/dir/netbox-secret.env',
    ):
        assert is_secret_env_file(name), name
    for name in ('auth-common.env', 'nginx.env', 'netbox.env', 'auth.env.example', 'secret.env.example'):
        assert not is_secret_env_file(name), name


def test_secure_secret_env_file(tmp_path):
    loose = tmp_path / 'postgres.env'
    loose.write_text('POSTGRES_PASSWORD=x\n')
    loose.chmod(0o664)
    assert secure_secret_env_file(str(loose))
    assert _mode(loose) == 0o600
    # already private: unchanged, including something tighter than 0600
    assert not secure_secret_env_file(str(loose))
    loose.chmod(0o400)
    assert not secure_secret_env_file(str(loose))
    assert _mode(loose) == 0o400

    plain = tmp_path / 'nginx.env'
    plain.write_text('NGINX_SSL=true\n')
    plain.chmod(0o664)
    assert not secure_secret_env_file(str(plain))
    assert _mode(plain) == 0o664

    assert not secure_secret_env_file(str(tmp_path / 'auth.env'))  # missing


def test_new_files_from_templates(tmp_path, umask_002):
    out_dir = tmp_path / 'config'
    out_dir.mkdir()
    write_configuration_files(MalcolmConfig(), str(out_dir))

    written = sorted(out_dir.glob('*.env'))
    templates = {name[: -len('.example')] for name in os.listdir(REPO_CONFIG_DIR) if name.endswith('.env.example')}
    assert {p.name for p in written} >= templates
    secret = [p for p in written if is_secret_env_file(p)]
    expected_secret = {'auth.env', 'keycloak.env', 'postgres.env', 'valkey.env', 'netbox-secret.env'}
    assert {p.name for p in secret} >= expected_secret
    for p in written:
        assert _mode(p) == (0o600 if p in secret else 0o664), p.name


def test_existing_files(tmp_path):
    out_dir = tmp_path / 'config'
    out_dir.mkdir()
    MalcolmConfig().generate_env_files(str(out_dir))
    (out_dir / 'keycloak.env').chmod(0o664)
    (out_dir / 'netbox-secret.env').chmod(0o644)
    (out_dir / 'postgres.env').chmod(0o400 | 0o200)
    (out_dir / 'nginx.env').chmod(0o640)
    (out_dir / 'auth-common.env').chmod(0o664)

    write_configuration_files(MalcolmConfig(), str(out_dir))

    assert _mode(out_dir / 'keycloak.env') == 0o600
    assert _mode(out_dir / 'netbox-secret.env') == 0o600
    assert _mode(out_dir / 'postgres.env') == 0o600
    # files without secrets keep whatever they had
    assert _mode(out_dir / 'nginx.env') == 0o640
    assert _mode(out_dir / 'auth-common.env') == 0o664


def test_restored_from_settings_file_backup(tmp_path, umask_002):
    backup_dir = tmp_path / 'backup'
    backup_dir.mkdir()
    (backup_dir / 'valkey.env').write_text('VALKEY_PASSWORD=from-backup\n')
    out_dir = tmp_path / 'config'
    out_dir.mkdir()

    write_configuration_files(
        MalcolmConfig(), str(out_dir), raw_envs=base64_encode_files_in_dir(str(backup_dir), '*.env')
    )
    assert 'VALKEY_PASSWORD=from-backup' in (out_dir / 'valkey.env').read_text()
    assert _mode(out_dir / 'valkey.env') == 0o600


def test_failed_write_leaves_modes_alone(tmp_path):
    out_dir = tmp_path / 'config'
    out_dir.mkdir()
    (out_dir / 'auth.env').write_text('MALCOLM_USERNAME=analyst\n')
    (out_dir / 'auth.env').chmod(0o644)
    with pytest.raises(RuntimeError):
        with staged_env_dir(str(out_dir)) as staging_dir:
            shutil.copyfile(
                os.path.join(REPO_CONFIG_DIR, 'postgres.env.example'), os.path.join(staging_dir, 'postgres.env')
            )
            raise RuntimeError('boom')
    assert _mode(out_dir / 'auth.env') == 0o644
    assert not (out_dir / 'postgres.env').exists()
