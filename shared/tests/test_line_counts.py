"""Line counts used by the kiosk must survive individual log rotation failures."""

import pytest

import malcolm_utils


@pytest.mark.parametrize('unavailable', ['missing', 'directory'])
def test_batch_preserves_readable_logs_when_one_path_fails(tmp_path, unavailable):
    conn = tmp_path / 'conn.log'
    conn.write_text('connection one\nconnection two\nconnection three\n')
    dns = tmp_path / 'dns.log'
    dns.write_text('query one\nquery two\n')
    failed = tmp_path / 'rotated.log'
    if unavailable == 'directory':
        failed.mkdir()

    assert malcolm_utils.count_lines_wc_batch([str(conn), str(failed), str(dns)]) == [
        (str(conn), 3),
        (str(failed), 0),
        (str(dns), 2),
    ]


def test_batch_counts_readable_logs_with_one_subprocess(tmp_path, monkeypatch):
    log = tmp_path / 'conn.log'
    log.write_text('one\ntwo\n')
    run = malcolm_utils.subprocess.run
    calls = []

    def record_run(*args, **kwargs):
        calls.append(args[0])
        return run(*args, **kwargs)

    monkeypatch.setattr(malcolm_utils.subprocess, 'run', record_run)

    assert malcolm_utils.count_lines_wc_batch([str(log)]) == [(str(log), 2)]
    assert calls == [['wc', '-l', str(log)]]


def test_empty_batch_does_not_spawn_wc(monkeypatch):
    def unexpected_run(*args, **kwargs):
        pytest.fail('wc should not run for an empty batch')

    monkeypatch.setattr(malcolm_utils.subprocess, 'run', unexpected_run)
    assert malcolm_utils.count_lines_wc_batch([]) == []
