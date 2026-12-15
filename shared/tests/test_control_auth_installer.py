"""control.py hands authentication to the installer and keeps certificate transfer as its own option.

auth_setup (and --auth) runs install.py --auth in a child process; start() does the same on a first
run with authentication files missing; --transfer-certs (transfer_certs) sends or receives client
certificates for log forwarding with croc.
"""

import logging
import os
import sys
from types import SimpleNamespace
from unittest.mock import Mock

import control
import dotenv
import pytest


class FakeProcess:
    """Stands in for Popen: records the command and returns a fixed exit code."""

    calls = []

    def __init__(self, cmd, **kwargs):
        FakeProcess.calls.append((cmd, kwargs))
        self.stdout = Mock()
        self.stdout.readline.return_value = b''
        self.returncode = FakeProcess.returncode

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def poll(self):
        return self.returncode

    def wait(self):
        return self.returncode


@pytest.fixture
def malcolm_dir(tmp_path, monkeypatch):
    config_dir = tmp_path / 'config'
    config_dir.mkdir()
    # start() touches files in these
    (tmp_path / 'htadmin').mkdir()
    (tmp_path / 'nginx').mkdir()
    FakeProcess.calls = []
    FakeProcess.returncode = 0
    monkeypatch.setattr(control, 'Popen', FakeProcess)
    monkeypatch.setattr(control, 'GetMalcolmPath', lambda: str(tmp_path))
    monkeypatch.setattr(control, 'dotenvImported', dotenv)
    monkeypatch.setattr(control, 'MainDialog', None)
    monkeypatch.setattr(control, 'DisplayMessage', Mock())
    monkeypatch.setattr(
        control,
        'args',
        SimpleNamespace(
            configDir=str(config_dir),
            composeFile=str(tmp_path / 'docker-compose.yml'),
            composeProfile=control.PROFILE_MALCOLM,
            service=None,
            verbose=logging.WARNING,
        ),
    )
    return tmp_path


# ---------------------------------------------------------------------------------------------
# install.py --auth


def test_the_installer_runs_with_this_configuration(malcolm_dir):
    FakeProcess.returncode = 3
    assert control.runAuthInstaller() == 3
    (cmd, kwargs), = FakeProcess.calls
    assert cmd[:3] == [sys.executable, os.path.join(control.ScriptPath, 'install.py'), '--auth']
    assert cmd[cmd.index('--environment-dir-input') + 1] == control.args.configDir
    assert cmd[cmd.index('--environment-dir-output') + 1] == control.args.configDir
    assert cmd[cmd.index('--compose-file') + 1] == control.args.composeFile
    assert '--debug' not in cmd
    assert kwargs['cwd'] == str(malcolm_dir)
    # the installer's interface needs the terminal
    assert 'stdout' not in kwargs and 'stdin' not in kwargs


def test_the_auth_setup_options_are_gone():
    # authentication is configured through install.py --auth and settings files now
    assert not hasattr(control, 'authSetup')
    parser_args = open(control.__file__).read()
    assert "'--auth-noninteractive'" not in parser_args
    assert "'--auth-admin-username'" not in parser_args


def _start_until_auth_check(monkeypatch, tty, missing_before, missing_after):
    checks = iter([missing_before, missing_after])
    monkeypatch.setattr(control, 'MalcolmAuthFilesExist', lambda **kwargs: next(checks))
    monkeypatch.setattr(control, 'getNginxAuthMethod', lambda: 'basic')
    monkeypatch.setattr(control.sys, '__stdin__', SimpleNamespace(isatty=lambda: tty))
    installer = Mock(return_value=0)
    monkeypatch.setattr(control, 'runAuthInstaller', installer)
    # stop at the first thing start() does after the authentication check
    monkeypatch.setattr(control, 'keystore_op', Mock(side_effect=StopIteration))
    monkeypatch.setattr(control, 'composeContext', Mock())
    return installer


def test_first_start_runs_the_installer(malcolm_dir, monkeypatch):
    installer = _start_until_auth_check(monkeypatch, True, ['nginx/htpasswd'], [])
    with pytest.raises(StopIteration):
        control.start()
    installer.assert_called_once_with()


def test_start_stops_when_files_are_still_missing(malcolm_dir, monkeypatch):
    installer = _start_until_auth_check(monkeypatch, True, ['nginx/htpasswd'], ['nginx/htpasswd'])
    with pytest.raises(Exception, match='auth_setup'):
        control.start()
    installer.assert_called_once_with()


def test_start_without_a_terminal_does_not_prompt(malcolm_dir, monkeypatch):
    installer = _start_until_auth_check(monkeypatch, False, ['nginx/htpasswd'], ['nginx/htpasswd'])
    with pytest.raises(Exception, match='auth_setup'):
        control.start()
    installer.assert_not_called()


# ---------------------------------------------------------------------------------------------
# --transfer-certs


def test_transfer_needs_croc(malcolm_dir, monkeypatch):
    monkeypatch.setattr(control, 'find_tx_rx_script', lambda *args, **kwargs: None)
    with pytest.raises(Exception, match='croc'):
        control.transferCerts()


def test_malcolm_sends_new_client_certificates(malcolm_dir, monkeypatch):
    monkeypatch.setattr(control, 'find_tx_rx_script', lambda *args, **kwargs: 'tx-rx-secure.sh')
    monkeypatch.setattr(control, 'MalcolmTmpPath', str(malcolm_dir))
    generate = Mock(return_value=('ca.crt', 'client.crt', 'client.key'))
    monkeypatch.setattr(control, 'generate_transfer_client_certs', generate)

    assert control.transferCerts() == 0
    generate.assert_called_once()
    (cmd, _), = FakeProcess.calls
    assert cmd == ['tx-rx-secure.sh', '-t', 'ca.crt', 'client.crt', 'client.key']
    assert 'transfer_certs on the sensor' in control.DisplayMessage.call_args.args[0]


def _sensor_transfer(malcolm_dir, monkeypatch, receive):
    """A Hedgehog with working certificates, and a croc transfer that calls receive(out_dir)."""
    control.args.composeProfile = control.PROFILE_HEDGEHOG
    monkeypatch.setattr(control, 'find_tx_rx_script', lambda *args, **kwargs: 'tx-rx-secure.sh')
    monkeypatch.setattr(control, 'AskForStrings', lambda **kwargs: ['192.0.2.1', 'one-time-phrase'])
    certs_dir = malcolm_dir / 'filebeat' / 'certs'
    certs_dir.mkdir(parents=True)
    for name in ('ca.crt', 'client.crt', 'client.key'):
        (certs_dir / name).write_text(f'old {name}')
    commands = []

    def transfer(cmd, title):
        commands.append(cmd)
        return receive(cmd[cmd.index('-o') + 1])

    monkeypatch.setattr(control, 'streamTransfer', transfer)
    return certs_dir, commands


def test_a_sensor_receives_them(malcolm_dir, monkeypatch):
    def receive(out_dir):
        for name in ('ca.crt', 'client.crt', 'client.key'):
            with open(os.path.join(out_dir, name), 'w') as f:
                f.write(f'new {name}')
        return 0

    certs_dir, commands = _sensor_transfer(malcolm_dir, monkeypatch, receive)
    assert control.transferCerts() == 0
    (cmd,) = commands
    assert cmd[:5] == ['tx-rx-secure.sh', '-s', '192.0.2.1', '-r', 'one-time-phrase']
    # received somewhere else first, then put in place
    assert cmd[-1] != str(certs_dir)
    assert sorted(os.listdir(certs_dir)) == ['ca.crt', 'client.crt', 'client.key']
    assert (certs_dir / 'client.crt').read_text() == 'new client.crt'
    assert 'transfer_certs on Malcolm' in control.DisplayMessage.call_args.args[0]


def test_a_failed_receive_keeps_the_old_certificates(malcolm_dir, monkeypatch):
    def receive(out_dir):
        # croc fails partway: one file arrived
        with open(os.path.join(out_dir, 'ca.crt'), 'w') as f:
            f.write('new ca.crt')
        return 1

    certs_dir, _ = _sensor_transfer(malcolm_dir, monkeypatch, receive)
    assert control.transferCerts() == 1
    for name in ('ca.crt', 'client.crt', 'client.key'):
        assert (certs_dir / name).read_text() == f'old {name}'


def test_an_incomplete_receive_keeps_the_old_certificates(malcolm_dir, monkeypatch):
    def receive(out_dir):
        # croc reports success, but the client key never arrived
        for name in ('ca.crt', 'client.crt'):
            with open(os.path.join(out_dir, name), 'w') as f:
                f.write(f'new {name}')
        return 0

    certs_dir, _ = _sensor_transfer(malcolm_dir, monkeypatch, receive)
    assert control.transferCerts() == 1
    for name in ('ca.crt', 'client.crt', 'client.key'):
        assert (certs_dir / name).read_text() == f'old {name}'


def test_a_failed_transfer_is_reported(malcolm_dir, monkeypatch):
    control.args.composeProfile = control.PROFILE_HEDGEHOG
    FakeProcess.returncode = 1
    monkeypatch.setattr(control, 'find_tx_rx_script', lambda *args, **kwargs: 'tx-rx-secure.sh')
    monkeypatch.setattr(control, 'AskForStrings', lambda **kwargs: ['192.0.2.1', 'one-time-phrase'])
    assert control.transferCerts() == 1


def test_cancelling_the_prompt_transfers_nothing(malcolm_dir, monkeypatch):
    control.args.composeProfile = control.PROFILE_HEDGEHOG
    monkeypatch.setattr(control, 'find_tx_rx_script', lambda *args, **kwargs: 'tx-rx-secure.sh')
    monkeypatch.setattr(control, 'AskForStrings', Mock(side_effect=control.DialogCanceledException))
    assert control.transferCerts() == 1
    assert not FakeProcess.calls


# ---------------------------------------------------------------------------------------------
# combined operations: --auth / --transfer-certs with --start / --restart


def _operations(monkeypatch, auth=0, transfer=0, **flags):
    calls = []
    defaults = dict(
        cmdNetboxFetchPluginRequirements=False,
        cmdAuthSetup=False,
        cmdTransferCerts=False,
        cmdRestart=False,
        cmdStop=False,
        cmdWipe=False,
        cmdStart=False,
        cmdLogs=False,
        cmdStatus=False,
        cmdPrintURLs=False,
        quiet=True,
        netboxBackupFile=None,
        netboxRestoreFile=None,
    )
    control.args = SimpleNamespace(**{**defaults, **flags})
    monkeypatch.setattr(control, 'runAuthInstaller', lambda: calls.append('auth') or auth)
    monkeypatch.setattr(control, 'transferCerts', lambda: calls.append('transfer') or transfer)
    monkeypatch.setattr(control, 'stop', lambda wipe=False: calls.append('stop'))
    monkeypatch.setattr(control, 'start', lambda: calls.append('start'))
    return calls


def test_auth_comes_before_restarting(malcolm_dir, monkeypatch):
    calls = _operations(monkeypatch, cmdAuthSetup=True, cmdTransferCerts=True, cmdRestart=True)
    control.runRequestedOperations()
    assert calls == ['auth', 'transfer', 'stop', 'start']


@pytest.mark.parametrize('flags', [{'cmdStart': True}, {'cmdRestart': True}, {'cmdTransferCerts': True}])
def test_a_failed_auth_ends_the_run(malcolm_dir, monkeypatch, flags):
    calls = _operations(monkeypatch, auth=3, cmdAuthSetup=True, **flags)
    with pytest.raises(SystemExit) as exit_info:
        control.runRequestedOperations()
    assert exit_info.value.code == 3
    # nothing after it ran: no transfer, and Malcolm wasn't stopped or started
    assert calls == ['auth']


@pytest.mark.parametrize('flags', [{'cmdStart': True}, {'cmdRestart': True}])
def test_a_failed_transfer_ends_the_run(malcolm_dir, monkeypatch, flags):
    calls = _operations(monkeypatch, transfer=1, cmdTransferCerts=True, **flags)
    with pytest.raises(SystemExit) as exit_info:
        control.runRequestedOperations()
    assert exit_info.value.code == 1
    assert calls == ['transfer']
