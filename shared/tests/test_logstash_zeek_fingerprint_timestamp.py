"""Check the Zeek timestamp filter and its use by the fingerprint pipeline."""

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / 'logstash/ruby/zeek_fingerprint_timestamp.rb'
PIPELINE = ROOT / 'logstash/pipelines/zeek'

RUBY_HARNESS = r"""
require 'json'
require 'time'

class TimestampFilter
  class_eval(File.read(ARGV[0]), ARGV[0])
end

class FakeEvent
  attr_reader :fields

  def initialize(raw)
    @fields = { '[zeek][ts]' => raw }
  end

  def get(key)
    @fields[key]
  end

  def set(key, value)
    @fields[key] = value
  end
end

module LogStash
  class Timestamp
    def self.at(value)
      value.utc.iso8601(3)
    end
  end
end

cases = JSON.parse(STDIN.read)
result = cases.map do |c|
  event = FakeEvent.new(c['raw'])
  filter = TimestampFilter.new
  filter.register('enabled' => c['enabled'])
  raise 'filter must return the event' unless filter.filter(event) == [event]
  raise 'capture changed the original timestamp' unless event.get('[zeek][ts]') == c['raw']
  if c['calculate_ms']
    eval(ARGV[1])
  end
  event.fields
end
puts JSON.generate(result)
"""


@pytest.fixture(scope='module')
def run_filter():
    if shutil.which('ruby') is None:
        pytest.skip('requires ruby')
    mutate = (PIPELINE / '1200_zeek_mutate.conf').read_text()
    code = re.search(r'id => "ruby_zeek_timestamp_calc".*?code => "(.*?)"\s*\}', mutate, re.S)
    assert code is not None

    def run(cases):
        proc = subprocess.run(
            ['ruby', '-e', RUBY_HARNESS, str(SCRIPT), code.group(1)],
            input=json.dumps(cases),
            capture_output=True,
            text=True,
            check=True,
            timeout=30,
        )
        return json.loads(proc.stdout)

    return run


def case(raw, enabled='true', calculate_ms=True):
    return {'raw': raw, 'enabled': enabled, 'calculate_ms': calculate_ms}


def test_submillisecond_precision_and_legacy_mode(run_filter):
    values = ['1700000000.123101', '1700000000.123399']
    key = '[@metadata][zeek_fingerprint_ts_us]'
    enabled = run_filter([case(raw) for raw in values])
    disabled = run_filter([case(raw, 'false') for raw in values])
    assert [e[key] for e in enabled] == ['1700000000123101', '1700000000123399']
    assert [e['[@timestamp]'] for e in enabled] == [e['[@timestamp]'] for e in disabled]
    assert enabled[0]['[@timestamp]'] == enabled[1]['[@timestamp]']
    assert all(key not in e for e in disabled)


def test_timestamp_encodings_are_canonical(run_filter):
    rows = run_filter(
        [
            case('1700000000.123456'),
            case(1700000000.123456),
            case('1.700000000123456e9'),
            case('2023-11-14T22:13:20.123456Z'),
            case('2023-11-14T23:13:20.123456+01:00'),
        ]
    )
    assert {e['[@metadata][zeek_fingerprint_ts_us]'] for e in rows} == {'1700000000123456'}
    assert {e['[timestamp]'] for e in rows} == {1700000000123}
    assert {e['[@timestamp]'] for e in rows} == {'2023-11-14T22:13:20.123Z'}
    assert {e['[firstPacket]'] for e in rows} == {1700000000123}


@pytest.mark.parametrize(
    'raw',
    [None, 0, '0.000000', '', '-', 'not a timestamp', 'NaN', 'Infinity', '1e10000', [], {}],
)
def test_missing_or_invalid_timestamp_uses_legacy_path(run_filter, raw):
    [row] = run_filter([case(raw, calculate_ms=False)])
    assert row == {'[zeek][ts]': raw}


def test_fingerprint_substitution_surrounds_all_branches():
    text = (PIPELINE / '2000_fingerprint.conf').read_text()
    before = text.index('id => "mutate_use_zeek_fingerprint_timestamp"')
    after = text.index('id => "mutate_restore_zeek_display_timestamp"')
    fingerprint_ids = list(re.finditer(r'id => "fingerprint_zeek_', text))
    assert fingerprint_ids
    assert all(before < match.start() < after for match in fingerprint_ids)
    # Keep upstream's existing per-dataset fingerprint input fields.
    # ICCP, MPLS and SLMP already retain the original microsecond timestamp.
    sources = re.findall(
        r'id => "fingerprint_zeek_([^"]+)"[^}]*?source => \[(.*?)\]\s*concatenate_sources',
        text[before:after],
        re.S,
    )
    # The SLMP branch has an explanatory comment before the plugin ID;
    # each fingerprint source list must be accounted for.
    assert len(sources) == len(fingerprint_ids)
    raw_datasets = {
        'iccp', 'iccp_controls', 'iccp_errors', 'iccp_objects',
        'iccp_transfers', 'mpls', 'slmp',
    }
    assert {name for name, fields in sources if '"[@metadata][zeek_ts_raw]"' in fields} == raw_datasets
    assert all(
        ('"[@metadata][zeek_ts_raw]"' in fields and '"[zeek][ts]"' not in fields)
        if name in raw_datasets else ('"[zeek][ts]"' in fields)
        for name, fields in sources
    )
    assert text.count('if ([@metadata][zeek_fingerprint_ts_us])') == 2
    assert 'copy => { "[zeek][ts]" => "[@metadata][zeek_display_ts]" }' in text[:before]
    assert 'copy => { "[@metadata][zeek_fingerprint_ts_us]" => "[zeek][ts]" }' in text[before:after]
    assert 'copy => { "[@metadata][zeek_display_ts]" => "[zeek][ts]" }' in text[after:]
