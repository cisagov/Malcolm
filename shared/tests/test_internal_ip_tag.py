"""Internal/external address classification in logstash/ruby/internal_ip_tag.rb."""

import json
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / 'logstash/ruby/internal_ip_tag.rb'

# lru_reredux ships in the Logstash image only; a pass-through cache is enough here.
LRU_STUB = """
module LruReredux
  class ThreadSafeCache
    def initialize(*); end

    def getset(_key)
      yield
    end
  end
end
"""

RUBY_HARNESS = """
def test(*args); end

class FakeEvent
  def initialize(fields)
    @fields = fields
  end

  def get(key)
    @fields[key]
  end

  def set(key, value)
    @fields[key] = value
  end

  def tag(value)
    (@fields['tags'] ||= []) << value
  end
end

require 'json'
load ARGV[0]
register({ 'field' => 'ip', 'tag' => 'internal', 'network_type_target' => 'type' })
result = JSON.parse(STDIN.read).to_h do |ip|
  event = FakeEvent.new({ 'ip' => ip })
  raise 'filter must return the input event' unless filter(event) == [event]
  [ip, [(event.get('tags') || []).include?('internal'), event.get('type')]]
end
puts JSON.generate(result)
"""

CASES = {
    # special-purpose IPv4
    '10.1.2.3': (True, 'ipv4'),
    '192.168.1.100': (True, 'ipv4'),
    '100.64.0.1': (True, 'ipv4'),
    '127.0.0.1': (True, 'ipv4'),
    '224.0.0.251': (True, 'ipv4'),
    # public IPv4
    '8.8.8.8': (False, 'ipv4'),
    '1.1.1.1': (False, 'ipv4'),
    # special-purpose IPv6
    '::': (True, 'ipv6'),
    '::1': (True, 'ipv6'),
    'fc00::1234': (True, 'ipv6'),
    'fd12:3456:789a::1': (True, 'ipv6'),
    'fe80::1': (True, 'ipv6'),
    'ff02::fb': (True, 'ipv6'),
    # public IPv6 (global unicast)
    '2606:4700:4700::1111': (False, 'ipv6'),
    '2001:4860:4860::8888': (False, 'ipv6'),
    '2a00:1450:4009:81f::200e': (False, 'ipv6'),
    # IPv6 documentation, benchmarking, discard
    '2001:db8::1': (True, 'ipv6'),
    '2001:2::1': (True, 'ipv6'),
    '100::1': (True, 'ipv6'),
    # IPv4-mapped IPv6 is classified as its IPv4 address
    '::ffff:10.1.2.3': (True, 'ipv4'),
    '::ffff:8.8.8.8': (False, 'ipv4'),
    # not an address
    'not-an-ip': (False, None),
}


@pytest.fixture(scope='module')
def classified(tmp_path_factory):
    ruby = shutil.which('ruby')
    if ruby is None:
        pytest.skip('Ruby interpreter is not installed')
    stub_dir = tmp_path_factory.mktemp('rubylib')
    (stub_dir / 'lru_reredux.rb').write_text(LRU_STUB)
    result = subprocess.run(
        [ruby, '-I', str(stub_dir), '-e', RUBY_HARNESS, str(SCRIPT)],
        input=json.dumps(list(CASES)),
        capture_output=True,
        text=True,
        check=True,
        timeout=10,
    )
    return {ip: tuple(value) for ip, value in json.loads(result.stdout).items()}


@pytest.mark.parametrize('ip', list(CASES))
def test_internal_ip_classification(classified, ip):
    assert classified[ip] == CASES[ip]
