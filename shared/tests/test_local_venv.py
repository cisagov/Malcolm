"""malcolm_utils.add_local_venv: Malcolm's scripts use the modules in <Malcolm>/.venv without activating it."""

import os
import sys

import pytest

from malcolm_utils import add_local_venv

THIS_VERSION = f'{sys.version_info[0]}.{sys.version_info[1]}'


@pytest.fixture(autouse=True)
def isolated_sys_path(monkeypatch):
    monkeypatch.setattr(sys, 'path', list(sys.path))


def _venv(tmp_path, version=THIS_VERSION, site_packages=True):
    venv = tmp_path / '.venv'
    venv.mkdir()
    (venv / 'pyvenv.cfg').write_text(f'home = /usr/bin\ninclude-system-site-packages = false\nversion = {version}.1\n')
    path = venv / 'lib' / f'python{version}' / 'site-packages'
    if site_packages:
        path.mkdir(parents=True)
    return venv, path


def test_no_venv_changes_nothing(tmp_path):
    before = list(sys.path)
    assert add_local_venv(str(tmp_path)) == (None, None)
    assert sys.path == before


@pytest.mark.skipif(sys.platform.startswith('win'), reason='POSIX venv layout')
def test_its_modules_are_found_ahead_of_the_systems(tmp_path):
    _, site_packages = _venv(tmp_path)
    (site_packages / 'malcolm_venv_probe.py').write_text('WHERE = "venv"\n')
    # a .pth file is processed, as it would be in an activated venv
    (tmp_path / 'extra').mkdir()
    (tmp_path / 'extra' / 'malcolm_venv_pth_probe.py').write_text('')
    (site_packages / 'extra.pth').write_text(str(tmp_path / 'extra') + '\n')

    added, problem = add_local_venv(str(tmp_path))
    assert (added, problem) == (str(site_packages), None)
    import malcolm_venv_probe
    import malcolm_venv_pth_probe  # noqa: F401

    assert malcolm_venv_probe.WHERE == 'venv'
    system = [i for i, p in enumerate(sys.path) if os.path.basename(p) in ('site-packages', 'dist-packages')]
    assert sys.path.index(str(site_packages)) == system[0]
    # running it again doesn't add it twice
    add_local_venv(str(tmp_path))
    assert sys.path.count(str(site_packages)) == 1


def test_a_venv_for_another_python_is_skipped(tmp_path):
    other = '2.7' if THIS_VERSION != '2.7' else '3.99'
    _venv(tmp_path, version=other)
    before = list(sys.path)
    added, problem = add_local_venv(str(tmp_path))
    assert added is None
    assert f'Python {other}' in problem and '-m venv --clear' in problem
    assert sys.path == before


def test_the_venvs_own_python_needs_nothing(tmp_path, monkeypatch):
    venv, _ = _venv(tmp_path)
    monkeypatch.setattr(sys, 'prefix', str(venv))
    before = list(sys.path)
    assert add_local_venv(str(tmp_path)) == (None, None)
    assert sys.path == before


@pytest.mark.skipif(sys.platform.startswith('win'), reason='POSIX venv layout')
def test_a_venv_without_site_packages_is_reported(tmp_path):
    _venv(tmp_path, site_packages=False)
    added, problem = add_local_venv(str(tmp_path))
    assert added is None and 'site-packages' in problem
