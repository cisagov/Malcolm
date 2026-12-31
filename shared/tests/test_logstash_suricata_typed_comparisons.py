"""Suricata's EVE JSON numbers and booleans are not compared with strings in the Logstash pipeline.

Logstash conditionals don't convert types: a JSON 0 is not equal to "0", and a JSON true is not equal to 'true'. These
tests check the pipeline files statically, so no Logstash is needed.
"""

import re
from pathlib import Path

import pytest

PIPELINE = Path(__file__).resolve().parents[2] / 'logstash' / 'pipelines' / 'suricata'


@pytest.mark.parametrize('field', ['[suricata][tunnel][src_port]', '[suricata][tunnel][dest_port]'])
def test_zero_tunnel_port_is_compared_as_number(field):
    conf = (PIPELINE / '11_suricata_logs.conf').read_text(encoding='utf-8')
    assert re.findall(re.escape(field) + r'\s*==\s*([^\s)]+)', conf) == ['0']


def test_flow_alerted_is_checked_as_boolean():
    conf = (PIPELINE / '19_severity.conf').read_text(encoding='utf-8')
    assert 'if ([suricata][flow][alerted]) {' in conf
