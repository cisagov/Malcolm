"""Regression coverage for opt-in standalone Hedgehog authentication setup."""

from types import SimpleNamespace
from unittest.mock import MagicMock, Mock

import control
import dotenv
import pytest


@pytest.fixture
def configured_sensor(tmp_path, monkeypatch):
    config_dir = tmp_path / 'config'
    config_dir.mkdir()
    (config_dir / 'filebeat.env').write_text('FILEBEAT_MAIN_LOGS=true\nOTHER=true\n')
    (config_dir / 'opensearch.env').write_text('OPENSEARCH_URL=https://example.invalid:9200\nOTHER=true\n')
    cert_dir = tmp_path / 'filebeat' / 'certs'
    cert_dir.mkdir(parents=True)
    monkeypatch.setattr(control, 'GetMalcolmPath', lambda: str(tmp_path))
    monkeypatch.setattr(control, 'getNginxAuthMethod', lambda: 'basic')
    monkeypatch.setattr(control, 'dotenvImported', dotenv)
    monkeypatch.setattr(control, 'which', lambda name: None)
    monkeypatch.setattr(control, 'MainDialog', None)
    monkeypatch.setattr(control, 'DisplayMessage', Mock())

    class AuthArgs(SimpleNamespace):
        def __getattr__(self, name):
            return False

    monkeypatch.setattr(
        control,
        'args',
        AuthArgs(configDir=str(config_dir), composeProfile=control.PROFILE_HEDGEHOG),
    )
    return config_dir, cert_dir


def test_standalone_files_keep_existing_certificates_and_other_settings(configured_sensor):
    config_dir, cert_dir = configured_sensor
    existing = cert_dir / 'client.crt'
    existing.write_bytes(b'existing certificate')
    control.prepareStandaloneHedgehog(str(config_dir), str(cert_dir))
    control.prepareStandaloneHedgehog(str(config_dir), str(cert_dir))
    assert dotenv.dotenv_values(config_dir / 'filebeat.env') == {'FILEBEAT_MAIN_LOGS': 'false', 'OTHER': 'true'}
    assert dotenv.dotenv_values(config_dir / 'opensearch.env') == {'OPENSEARCH_URL': '', 'OTHER': 'true'}
    assert existing.read_bytes() == b'existing certificate'
    assert (cert_dir / 'ca.crt').read_bytes() == b''
    assert (cert_dir / 'client.key').read_bytes() == b''


def test_interactive_all_skips_standalone_without_flag(configured_sensor, monkeypatch):
    config_dir, cert_dir = configured_sensor
    monkeypatch.setattr(control, 'ChooseOne', lambda *a, **kw: 'all')
    prompts = []

    def yes_or_no(prompt, **kwargs):
        prompts.append(prompt)
        return False

    monkeypatch.setattr(control, 'YesOrNo', yes_or_no)
    control.authSetup()
    assert prompts
    assert not any('standalone' in prompt.lower() for prompt in prompts)
    assert not (cert_dir / 'ca.crt').exists()
    assert dotenv.dotenv_values(config_dir / 'filebeat.env')['FILEBEAT_MAIN_LOGS'] == 'true'


@pytest.mark.parametrize('answer', [False, True])
def test_interactive_all_prompts_for_standalone_with_flag(configured_sensor, monkeypatch, answer):
    config_dir, cert_dir = configured_sensor
    control.args.authStandaloneHedgehog = True
    monkeypatch.setattr(control, 'ChooseOne', lambda *a, **kw: 'all')
    prompts = []

    def yes_or_no(prompt, **kwargs):
        prompts.append((prompt, kwargs.get('default')))
        return answer if 'standalone' in prompt.lower() else False

    monkeypatch.setattr(control, 'YesOrNo', yes_or_no)
    control.authSetup()
    standalone = [default for prompt, default in prompts if 'standalone' in prompt.lower()]
    assert standalone == [True]
    assert (cert_dir / 'ca.crt').exists() is answer
    assert dotenv.dotenv_values(config_dir / 'filebeat.env')['FILEBEAT_MAIN_LOGS'] == ('false' if answer else 'true')
    assert control.DisplayMessage.called is answer


def test_menu_selection_runs_standalone_and_warns(configured_sensor, monkeypatch):
    config_dir, cert_dir = configured_sensor
    monkeypatch.setattr(control, 'ChooseOne', lambda *a, **kw: 'standalone')
    monkeypatch.setattr(control, 'YesOrNo', Mock(side_effect=AssertionError('no prompt expected')))
    control.authSetup()
    assert (cert_dir / 'ca.crt').exists()
    assert dotenv.dotenv_values(config_dir / 'filebeat.env')['FILEBEAT_MAIN_LOGS'] == 'false'
    control.DisplayMessage.assert_called_once()
    assert 'FILEBEAT_MAIN_LOGS' in control.DisplayMessage.call_args.args[0]


def test_terminal_auth_menu_can_exit(configured_sensor, monkeypatch):
    _, cert_dir = configured_sensor
    choose_one = Mock(return_value='x')
    monkeypatch.setattr(control, 'ChooseOne', choose_one)
    monkeypatch.setattr(control, 'YesOrNo', Mock(side_effect=AssertionError('no prompt expected')))
    control.authSetup()
    menu_choices = choose_one.call_args.kwargs['choices']
    assert ('x', 'Exit configuration', False) in menu_choices
    assert not (cert_dir / 'ca.crt').exists()


def test_graphical_auth_menu_does_not_add_exit_choice(configured_sensor, monkeypatch):
    choose_one = Mock(return_value='all')
    monkeypatch.setattr(control, 'MainDialog', object())
    monkeypatch.setattr(control, 'ChooseOne', choose_one)
    monkeypatch.setattr(control, 'YesOrNo', lambda prompt, **kwargs: False)
    monkeypatch.setattr(control, 'ClearScreen', Mock())
    control.authSetup()
    assert not any(choice[0] == 'x' for choice in choose_one.call_args.kwargs['choices'])


def test_choose_one_accepts_choice_key(configured_sensor, monkeypatch):
    monkeypatch.setattr('builtins.input', lambda prompt: 'x')
    assert control.ChooseOne(
        'Configure Authentication',
        choices=[('all', 'Configure all', True), ('x', 'Exit', False)],
    ) == 'x'


@pytest.mark.parametrize('flag', [False, True])
def test_noninteractive_follows_flag(configured_sensor, monkeypatch, flag):
    config_dir, cert_dir = configured_sensor
    control.args.cmdAuthSetupNonInteractive = True
    control.args.authStandaloneHedgehog = flag
    monkeypatch.setattr(control, 'ChooseOne', Mock(side_effect=AssertionError('no menu expected')))
    # noninteractive YesOrNo accepts the default without prompting
    monkeypatch.setattr(control, 'YesOrNo', lambda prompt, **kwargs: kwargs['default'])
    control.authSetup()
    assert (cert_dir / 'ca.crt').exists() is flag
    assert dotenv.dotenv_values(config_dir / 'filebeat.env')['FILEBEAT_MAIN_LOGS'] == ('false' if flag else 'true')


def test_receiving_certificates_does_not_prompt_for_standalone(configured_sensor, monkeypatch):
    _, cert_dir = configured_sensor
    # with the flag, standalone would be in "all"; receiving certs is what skips it
    control.args.authStandaloneHedgehog = True
    monkeypatch.setattr(control, 'which', lambda name: name)
    monkeypatch.setattr(control, 'ChooseOne', lambda *a, **kw: 'all')
    prompts = []

    def yes_or_no(prompt, **kwargs):
        prompts.append(prompt)
        return 'Receive client certificates' in prompt

    monkeypatch.setattr(control, 'YesOrNo', yes_or_no)
    monkeypatch.setattr(control, 'DisplayMessage', Mock())
    monkeypatch.setattr(control, 'AskForStrings', lambda **kwargs: ('192.0.2.1', 'one-time-phrase'))
    process = Mock()
    process.stdout.readline.return_value = b''
    process.poll.return_value = 0
    transfer = MagicMock()
    transfer.__enter__.return_value = process
    monkeypatch.setattr(control, 'Popen', Mock(return_value=transfer))
    control.authSetup()
    assert control.Popen.called
    assert not any('standalone' in prompt.lower() for prompt in prompts)
    assert not (cert_dir / 'ca.crt').exists()


def test_standalone_writes_placeholder_credentials_only_when_missing(configured_sensor, tmp_path):
    config_dir, cert_dir = configured_sensor
    curlrc = tmp_path / '.opensearch.primary.curlrc'
    control.prepareStandaloneHedgehog(str(config_dir), str(cert_dir))
    first = control.ParseCurlFile(str(curlrc))
    assert first['user'] == 'standalone'
    assert first['password']
    assert (curlrc.stat().st_mode & 0o777) == 0o600

    # a second run, or real credentials, are left alone
    control.prepareStandaloneHedgehog(str(config_dir), str(cert_dir))
    assert control.ParseCurlFile(str(curlrc))['password'] == first['password']
    curlrc.write_text('user: "real:secret"\n')
    control.prepareStandaloneHedgehog(str(config_dir), str(cert_dir))
    assert curlrc.read_text() == 'user: "real:secret"\n'
