"""run_process's debug output can leave out stdin, which is how secrets get passed to commands."""

import logging
import sys

from malcolm_utils import run_process

COMMAND = [sys.executable, '-c', 'import sys; sys.stdout.write(str(len(sys.stdin.read())))']


def test_stdin_shown_by_default(capsys):
    err, out = run_process(COMMAND, stdin='not-a-secret', debug=True)
    assert (err, out[0]) == (0, '12')
    assert '(not-a-secret)' in capsys.readouterr().err


def test_stdin_redacted(capsys):
    err, out = run_process(COMMAND, stdin='hunter2-password', debug=True, redact_stdin=True)
    # the command still gets its input
    assert (err, out[0]) == (0, '16')
    debug_line = capsys.readouterr().err
    assert 'hunter2' not in debug_line
    assert '(<16 characters of input not shown>)' in debug_line


def test_stdin_redacted_with_logger(caplog):
    logger = logging.getLogger('run-process-redaction-test')
    with caplog.at_level(logging.DEBUG, logger=logger.name):
        run_process(COMMAND, stdin='hunter2-password', debug=True, logger=logger, redact_stdin=True)
    assert 'hunter2' not in caplog.text
    assert 'characters of input not shown' in caplog.text


def test_stdin_redacted_on_retry(capsys):
    failing = [sys.executable, '-c', 'import sys; sys.stdin.read(); sys.exit(3)']
    err, _ = run_process(failing, stdin='hunter2-password', debug=True, redact_stdin=True, retry=1, retrySleepSec=0)
    assert err == 3
    debug_lines = capsys.readouterr().err
    assert debug_lines.count('characters of input not shown') == 2
    assert 'hunter2' not in debug_lines


def test_no_stdin(capsys):
    run_process([sys.executable, '-c', 'pass'], debug=True, redact_stdin=True)
    assert ']() returned 0' in capsys.readouterr().err
