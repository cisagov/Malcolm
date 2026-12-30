"""Scoped host and per-interface events from the miscbeat ruby filter.

The ruby filter in logstash/pipelines/beats/11_beats_logs.conf is run as-is
under a fake Logstash event. The host event keeps summed totals with
miscbeat.network.scope host, and each interface gets a cloned event with
scope interface and its own counters.
"""

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
BEATS_CONF = ROOT / 'logstash' / 'pipelines' / 'beats' / '11_beats_logs.conf'
TEMPLATE = ROOT / 'dashboards' / 'templates' / 'composable' / 'component' / 'miscbeat.json'

# sample from cisagov/Malcolm#775
SAMPLE_INTERFACES = {
    'enp0s25': {'rx_bytes': 41567998635, 'rx_packets': 32973850, 'rx_drop': 937050, 'rx_multicast': 1763303, 'tx_bytes': 2922109225, 'tx_packets': 8022167, 'tx_drop': 17},
    'br-dc02e1447c3b': {'rx_bytes': 352785510, 'rx_packets': 3278242, 'tx_bytes': 37200072449, 'tx_packets': 12930664, 'tx_drop': 5},
    'wg-oracle-link': {'rx_bytes': 389936, 'rx_packets': 3586, 'tx_bytes': 1169296, 'tx_packets': 23640, 'tx_errs': 820},
    'wg-guero-link': {'rx_bytes': 544756, 'rx_packets': 11588, 'tx_bytes': 800832, 'tx_packets': 14499, 'tx_errs': 826},
}

CASES = {
    'sample': SAMPLE_INTERFACES,
    'empty': {},
}

RUBY_HARNESS = r"""
require 'json'

class FakeEvent
  def initialize(fields)
    @fields = fields
  end

  def fields
    @fields
  end

  def get(path)
    parse(path).reduce(@fields) { |acc, key| acc.is_a?(Hash) ? acc[key] : nil }
  end

  def set(path, value)
    keys = parse(path)
    parent = keys[0..-2].reduce(@fields) { |acc, key| acc[key] ||= {} }
    parent[keys[-1]] = value
  end

  def remove(path)
    keys = parse(path)
    parent = keys[0..-2].reduce(@fields) { |acc, key| acc.is_a?(Hash) ? acc[key] : nil }
    parent.delete(keys[-1]) if parent.is_a?(Hash)
  end

  def clone
    FakeEvent.new(JSON.parse(JSON.generate(@fields)))
  end

  private

  def parse(path)
    path.scan(/\[([^\]]+)\]/).flatten
  end
end

summary_code, cases = JSON.parse(STDIN.read)

results = {}
cases.each do |name, interfaces|
  event = FakeEvent.new({})
  event.set('[miscbeat][network][details]', interfaces)
  created = []
  new_event_block = lambda { |e| created << e }
  eval(summary_code)
  results[name] = [event.fields] + created.map(&:fields)
end

puts JSON.generate(results)
"""


@pytest.fixture(scope='module')
def events():
    conf = BEATS_CONF.read_text(encoding='utf-8')
    match = re.search(r'id => "ruby_miscbeat_network_details_sum".*?code => "(.*?)"', conf, re.DOTALL)
    assert match, 'ruby_miscbeat_network_details_sum not found'
    code = match.group(1)
    proc = subprocess.run(
        ['ruby', '-e', RUBY_HARNESS],
        input=json.dumps([code, CASES]),
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout)


def net(doc):
    return doc['miscbeat']['network']


requires_ruby = pytest.mark.skipif(shutil.which('ruby') is None, reason='requires ruby')


@requires_ruby
def test_sample_emits_host_and_interface_events(events):
    docs = events['sample']
    assert len(docs) == 5
    host = net(docs[0])
    assert host['scope'] == 'host'
    assert 'interface' not in host
    assert host['bytes'] == {'rx': 41921718837, 'tx': 40124151802, 'total': 82045870639}
    assert host['drops'] == {'rx': 937050, 'tx': 22, 'total': 937072}
    assert host['errors'] == {'rx': 0, 'tx': 1646, 'total': 1646}
    interfaces = {net(doc)['interface']: net(doc) for doc in docs[1:]}
    assert sorted(interfaces) == sorted(SAMPLE_INTERFACES)
    for doc in interfaces.values():
        assert doc['scope'] == 'interface'
    assert interfaces['enp0s25']['bytes'] == {'rx': 41567998635, 'tx': 2922109225, 'total': 41567998635 + 2922109225}
    assert interfaces['enp0s25']['drops'] == {'rx': 937050, 'tx': 17, 'total': 937067}
    assert interfaces['wg-guero-link']['errors'] == {'rx': 0, 'tx': 826, 'total': 826}
    assert interfaces['wg-oracle-link']['drops'] == {'rx': 0, 'tx': 0, 'total': 0}
    for doc in docs:
        assert 'details' not in net(doc)


@requires_ruby
def test_empty_interfaces_emits_zero_host(events):
    docs = events['empty']
    assert len(docs) == 1
    host = net(docs[0])
    assert host['scope'] == 'host'
    assert host['bytes'] == {'rx': 0, 'tx': 0, 'total': 0}
    assert host['drops'] == {'rx': 0, 'tx': 0, 'total': 0}


def test_template_and_panels_use_scope():
    template = json.loads(TEMPLATE.read_text(encoding='utf-8'))
    network = template['template']['mappings']['properties']['miscbeat']['properties']['network']['properties']
    assert network['scope']['type'] == 'keyword'
    assert network['interface']['type'] == 'keyword'

    panels = 0
    for path in (ROOT / 'dashboards' / 'dashboards').rglob('*.json'):
        data = json.loads(path.read_text(encoding='utf-8'))
        for obj in data.get('objects', []):
            if obj.get('type') != 'visualization':
                continue
            vis_state = obj['attributes'].get('visState', '')
            if 'miscbeat.network.' not in vis_state:
                continue
            vis = json.loads(vis_state)
            assert vis['params']['filter']['query'] == 'miscbeat.network.scope:interface', (path.name, obj['attributes']['title'])
            panels += 1
    assert panels >= 7

    overview = json.loads((ROOT / 'dashboards' / 'dashboards' / 'beats' / 'Metricbeat-host-overview.json').read_text(encoding='utf-8'))
    drops = next(o for o in overview['objects'] if o.get('id') == '1a357a70-ebf5-11ec-a044-713f3297b517')
    vis = json.loads(drops['attributes']['visState'])
    for series in vis['params']['series']:
        assert series['split_mode'] == 'terms'
        assert series['terms_field'] == 'miscbeat.network.interface'
