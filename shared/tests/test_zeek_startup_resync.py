"""Exercise the deploy script's startup check with a simulated cluster and clock."""

import os
from pathlib import Path
import shutil
import subprocess

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / 'zeek/scripts/zeekdeploy.sh'


@pytest.fixture
def run_startup(tmp_path):
    grep = shutil.which('ggrep') or shutil.which('grep')
    if (
        grep is None
        or subprocess.run([grep, '-P', 'running'], input='running\n', capture_output=True, text=True).returncode
    ):
        pytest.skip('zeekdeploy.sh requires grep with PCRE support')
    stub_bin = tmp_path / 'bin'
    stub_bin.mkdir()
    (stub_bin / 'grep').symlink_to(grep)
    clock = tmp_path / 'clock'
    calls = tmp_path / 'calls'
    clock.write_text('0\n')
    calls.touch()
    stubs = {
        'sleep': '''#!/bin/bash
elapsed=$(cat "$CLOCK_FILE")
echo $((elapsed + $1)) > "$CLOCK_FILE"
''',
        'pidof': '''#!/bin/bash
for (( n=0; n < ACTUAL_PID_COUNT; n++ )); do printf '%s ' "$((100 + n))"; done
echo
''',
        'zeekctl': '''#!/bin/bash
elapsed=$(cat "$CLOCK_FILE")
printf '%s %s\n' "$1" "$elapsed" >> "$CALLS_FILE"
if [[ "$1" == status ]]; then
  echo 'Name Type Host Status Pid'
  for (( n=0; n < 3; n++ )); do
    if (( elapsed >= READY_AT || n == 0 )); then
      echo "worker-$n worker localhost running $((100 + n))"
    else
      echo "worker-$n worker localhost initializing"
    fi
  done
fi
''',
    }
    for name, content in stubs.items():
        path = stub_bin / name
        path.write_text(content)
        path.chmod(0o755)

    def run(*, ready_at=9999, wait_max=None, pid_count=3):
        source = SCRIPT.read_text()
        startup = source.split('# execute zeekctl\n', 1)[1].split('# keep track of intel updates', 1)[0]
        env = os.environ.copy()
        env.pop('ZEEK_RESYNC_WAIT_MAX', None)
        env.update(
            PATH=f'{stub_bin}{os.pathsep}{env["PATH"]}',
            ZEEK_CTL=str(stub_bin / 'zeekctl'),
            ZEEK_PROCS='3',
            CLOCK_FILE=str(clock),
            CALLS_FILE=str(calls),
            READY_AT=str(ready_at),
            ACTUAL_PID_COUNT=str(pid_count),
        )
        if wait_max is not None:
            env['ZEEK_RESYNC_WAIT_MAX'] = str(wait_max)
        result = subprocess.run(['bash', '-c', startup], env=env, capture_output=True, text=True, timeout=10)
        assert result.returncode == 0, result.stderr
        events = [(command, int(at)) for command, at in (line.split() for line in calls.read_text().splitlines())]
        return result, events, int(clock.read_text())

    return run


def test_slow_initialization_becomes_healthy_without_redeploy(run_startup):
    result, events, elapsed = run_startup(ready_at=50, wait_max=60)
    assert events == [('deploy', 0), ('status', 30), ('status', 40), ('status', 50)]
    assert elapsed == 50
    assert 'desync detected' not in result.stderr


@pytest.mark.parametrize('wait_max', [None, ''])
def test_persistent_desync_redeploys_after_default_deadline(run_startup, wait_max):
    result, events, elapsed = run_startup(wait_max=wait_max)
    assert events == [('deploy', 0), *[('status', at) for at in range(30, 211, 10)], ('deploy', 210)]
    assert elapsed == 220
    assert 'desync detected after 180s' in result.stderr


def test_already_healthy_cluster_does_not_wait_or_redeploy(run_startup):
    result, events, elapsed = run_startup(ready_at=0)
    assert events == [('deploy', 0), ('status', 30)]
    assert elapsed == 30
    assert 'desync detected' not in result.stderr


def test_cluster_becoming_healthy_at_deadline_is_not_redeployed(run_startup):
    result, events, elapsed = run_startup(ready_at=50, wait_max=20)
    assert events == [('deploy', 0), ('status', 30), ('status', 40), ('status', 50)]
    assert elapsed == 50
    assert 'desync detected' not in result.stderr


def test_short_final_interval_does_not_exceed_deadline(run_startup):
    result, events, elapsed = run_startup(wait_max=7)
    assert events == [('deploy', 0), ('status', 30), ('status', 37), ('deploy', 37)]
    assert elapsed == 47
    assert 'desync detected after 7s' in result.stderr


def test_missing_processes_do_not_trigger_state_resync(run_startup):
    result, events, elapsed = run_startup(wait_max=20, pid_count=2)
    assert events == [('deploy', 0), ('status', 30), ('status', 40), ('status', 50)]
    assert elapsed == 50
    assert 'desync detected' not in result.stderr


def test_zero_wait_checks_status_before_resync(run_startup):
    result, events, elapsed = run_startup(wait_max=0)
    assert events == [('deploy', 0), ('status', 30), ('deploy', 30)]
    assert elapsed == 40
    assert 'desync detected after 0s' in result.stderr
