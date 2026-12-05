"""gait's fields in Zeek TSV conn.log, ssl.log and ssh.log are parsed into the right keys.

Logstash parses Zeek TSV logs by position (logstash/pipelines/zeek/10xx_zeek_*.conf): a dissect
mapping for the expected column layout, and a split-and-zip Ruby fallback for other layouts. gait
(https://github.com/sandialabs/gait) adds columns to these three logs, so every layout Malcolm can
produce has to land in the right keys: gait can be turned off with ZEEK_DISABLE_GAIT, and ssl.log's
validation_status with ZEEK_DISABLE_SSL_VALIDATE_CERTS.

The expected layouts are the real "#fields" headers and rows that Zeek 9.0.2 wrote with Malcolm's
zeek/config/local.zeek and every package in zeek/zeek-packages.lock installed by
zeek/scripts/zeek_install_plugins.sh, for each combination of those two variables (see SAMPLES).
The rows come from gait with the fixes in sandialabs/gait 7f0dd9b; the pinned commit writes the same
columns in the same order. They are not derived from the pipeline files.

No Logstash is needed: the pipeline files get the same space-to-tab rewrite that
logstash/scripts/logstash-start.sh applies at startup (its sed commands are run as-is), the
dissect keys are compared with the headers, and the Ruby fallback code is run as-is under a small
harness. The field definitions (OpenSearch template, Arkime) and the Zeek and container
configuration are checked statically.
"""

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
PIPELINE_DIR = ROOT / 'logstash' / 'pipelines' / 'zeek'
START_SCRIPT = ROOT / 'logstash' / 'scripts' / 'logstash-start.sh'
PIPELINES = {'conn': '1015_zeek_conn.conf', 'ssl': '1060_zeek_ssl.conf', 'ssh': '1059_zeek_ssh.conf'}

GAIT_FIELDS = {
    'conn': ['orig_win_size', 'orig_win_scale', 'resp_win_size', 'resp_win_scale', 'orig_mss', 'resp_mss',
             'orig_ttl', 'resp_ttl', 'orig_df', 'resp_df', 'orig_tcp_options', 'resp_tcp_options',
             'tcp_handshake_duration'],
    'ssl': ['min_rtt', 'ssl_handshake_duration', 'delta_rtt_tcp_ssl', 'orig_hello_delay'],
    'ssh': ['min_rtt', 'delta_rtt_tcp_ssh', 'orig_ver_delay', 'auth_duration'],
}

# Zeek column name -> the key Malcolm's TSV parsing gives it (other dotted names, from nested records
#   like ssh.log's remote_location, use underscores)
RENAMES = {
    'conn': {'id.orig_h': 'orig_h', 'id.orig_p': 'orig_p', 'id.resp_h': 'resp_h', 'id.resp_p': 'resp_p'},
    'ssl': {'id.orig_h': 'orig_h', 'id.orig_p': 'orig_p', 'id.resp_h': 'resp_h', 'id.resp_p': 'resp_p',
            'version': 'ssl_version'},
    'ssh': {'id.orig_h': 'orig_h', 'id.orig_p': 'orig_p', 'id.resp_h': 'resp_h', 'id.resp_p': 'resp_p'},
}

# Real Zeek output, one "#fields" header and one row per log and configuration (see module docstring).
#   default:       neither variable set
#   no_gait:       ZEEK_DISABLE_GAIT=true
#   no_validation: ZEEK_DISABLE_SSL_VALIDATE_CERTS=true (ssl.log only; it doesn't change the others)
#   neither:       both set (ssl.log only)
SAMPLES = json.loads((Path(__file__).parent / 'test_logstash_zeek_gait_tsv.json').read_text())

RUBY_HARNESS = r"""
require 'json'

class ZipFilter
  def initialize(init)
    instance_eval(init)
  end

  def run(code, event)
    eval(code)
    event
  end
end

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
end

input = JSON.parse(STDIN.read)
filter = ZipFilter.new(input['init'])
results = input['rows'].map do |row|
  # mutate { split => { "[message]" => "\t" } } runs first
  filter.run(input['code'], FakeEvent.new({ '[message]' => row.split("\t", -1) })).get('[zeek_cols]')
end
puts JSON.generate(results)
"""


@pytest.fixture(scope='module')
def started_pipelines(tmp_path_factory):
    """The pipeline files after logstash-start.sh's space-to-tab rewrite (its sed commands, run as-is)."""
    work = tmp_path_factory.mktemp('pipelines')
    zeek_dir = work / 'zeek'
    zeek_dir.mkdir()
    for name in PIPELINES.values():
        shutil.copy(PIPELINE_DIR / name, zeek_dir / name)
    seds = [line.strip() for line in START_SCRIPT.read_text().splitlines()
            if line.strip().startswith('sed -i -E') and '"$PIPELINES_DIR"/zeek/*.conf' in line]
    assert len(seds) == 2, f'expected the two zeek TSV delimiter sed commands in {START_SCRIPT.name}, found {seds}'
    for cmd in seds:
        subprocess.run(['bash', '-c', cmd], check=True, env={'PIPELINES_DIR': str(work), 'PATH': '/usr/bin:/bin'})
    return {log: (zeek_dir / name).read_text() for log, name in PIPELINES.items()}


def header_keys(log, config):
    fields = SAMPLES[log][config]['fields'].split('\t')
    assert fields[0] == '#fields'
    return [RENAMES[log].get(f, f.replace('.', '_')) for f in fields[1:]]


DISSECT_IDS = {'conn': 'dissect_zeek_conn_with_all_fields', 'ssl': 'dissect_zeek_ssl_v1_with_ja4',
               'ssh': 'dissect_zeek_ssh_with_all_fields_with_hassh'}


def dissect_keys(text, log):
    m = re.search(r'id => "' + DISSECT_IDS[log] + r'"\s*mapping => \{\s*"\[message\]" => "(%\{\[zeek_cols\][^"]*)"', text)
    assert m, f'{DISSECT_IDS[log]} mapping not found'
    mapping = m.group(1)
    assert ' ' not in mapping, 'mapping still has space delimiters after the startup rewrite'
    keys = re.findall(r'%\{\[zeek_cols\]\[([^\]]+)\]\}', mapping)
    assert mapping == '\t'.join(f'%{{[zeek_cols][{k}]}}' for k in keys), 'dissect delimiters are not single tabs'
    return keys


def ruby_fallback(text, log):
    m = re.search(r'id => "ruby_zip_zeek_' + log + r'"(.*?)\n        \}', text, re.S)
    assert m, f'ruby_zip_zeek_{log} not found'
    init = re.search(r'^\s*init => "(.*)"$', m.group(1), re.M).group(1)
    code = re.search(r'^\s*code => "(.*)"$', m.group(1), re.M).group(1)
    return init, code


@pytest.mark.parametrize('log', sorted(PIPELINES))
def test_dissect_matches_default_layout(started_pipelines, log):
    # with the default settings every column has a dissect key, in order, so dissect succeeds and
    # nothing is left for the last key to absorb
    assert dissect_keys(started_pipelines[log], log) == header_keys(log, 'default')


@pytest.mark.parametrize('log', sorted(PIPELINES))
def test_dissect_fails_for_other_layouts(started_pipelines, log):
    # with fewer columns, dissect runs out of delimiters and tags _dissectfailure, so the split/zip
    # fallback parses the line (dissect fails when a delimiter isn't found)
    keys = dissect_keys(started_pipelines[log], log)
    for config, sample in SAMPLES[log].items():
        if config != 'default':
            assert len(sample['row'].split('\t')) < len(keys), (log, config)


@pytest.mark.parametrize('log', sorted(PIPELINES))
def test_ruby_fallback_assigns_every_layout(started_pipelines, log):
    if not shutil.which('ruby'):
        pytest.skip('ruby is not installed')
    init, code = ruby_fallback(started_pipelines[log], log)
    configs = sorted(SAMPLES[log])
    rows = [SAMPLES[log][c]['row'] for c in configs]
    out = subprocess.run(['ruby', '-e', RUBY_HARNESS], input=json.dumps({'init': init, 'code': code, 'rows': rows}),
                         capture_output=True, text=True, check=True)
    for config, row, got in zip(configs, rows, json.loads(out.stdout)):
        expected = dict(zip(header_keys(log, config), row.split('\t')))
        got = {k: v for k, v in got.items() if v is not None}  # unmatched names are nil, then compacted away
        assert got == expected, (log, config)


@pytest.mark.parametrize('log', sorted(PIPELINES))
def test_gait_columns_come_last(log):
    # gait is loaded after every other package, so its columns are the last ones when it's enabled
    keys = header_keys(log, 'default')
    assert keys[-len(GAIT_FIELDS[log]):] == GAIT_FIELDS[log]
    for config, sample in SAMPLES[log].items():
        present = [f for f in GAIT_FIELDS[log] if f in header_keys(log, config)]
        assert present == ([] if config in ('no_gait', 'neither') else GAIT_FIELDS[log]), (log, config)


def test_opensearch_mappings():
    template = json.loads((ROOT / 'dashboards' / 'templates' / 'composable' / 'component' / 'zeek.json').read_text())
    zeek = template['template']['mappings']['properties']['zeek']['properties']
    interval = {'type': 'scaled_float', 'scaling_factor': 1000000}
    for log, fields in GAIT_FIELDS.items():
        props = zeek[log]['properties']
        for field in fields:
            if field.endswith(('_df', '_tcp_options')):
                assert props[field] == {'type': 'keyword'}, (log, field)
            elif field.startswith(('orig_win', 'resp_win', 'orig_mss', 'resp_mss', 'orig_ttl', 'resp_ttl')):
                assert props[field] == {'type': 'integer'}, (log, field)
            else:
                assert props[field] == interval, (log, field)


def test_arkime_fields():
    config = (ROOT / 'arkime' / 'etc' / 'config.ini').read_text()
    wise = (ROOT / 'arkime' / 'wise' / 'source.zeeklogs.js').read_text()
    for log, fields in GAIT_FIELDS.items():
        detail = re.search(rf'^o_zeek_{log}=.*;fields:(.*)$', config, re.M).group(1).split(',')
        for field in fields:
            name = f'zeek.{log}.{field}'
            assert re.search(rf'^{re.escape(name)}=db:{re.escape(name)};group:zeek_{log};', config, re.M), name
            assert name in detail, name
            assert f'"{name}",' in wise, name


def test_zeek_and_container_configuration():
    local = (ROOT / 'zeek' / 'config' / 'local.zeek').read_text()
    assert 'global disable_gait = (getenv("ZEEK_DISABLE_GAIT") == true_regex) ? T : F;' in local
    load = local.index('@if (!disable_gait)\n  @load gait/zeek\n@endif')
    # loaded after the zkg packages and the other clone: package, so its columns come last
    assert local.index('@load packages') < local.index('@load ACID/scripts') < load
    assert re.search(r'^ZEEK_DISABLE_GAIT=$', (ROOT / 'config' / 'zeek.env.example').read_text(), re.M)
    dockerfile = (ROOT / 'Dockerfiles' / 'zeek.Dockerfile').read_text()
    assert 'ARG ZEEK_DISABLE_GAIT=\n' in dockerfile and 'ENV ZEEK_DISABLE_GAIT=$ZEEK_DISABLE_GAIT\n' in dockerfile
    listed = [line for line in (ROOT / 'zeek' / 'zeek-packages.list').read_text().splitlines()
              if line.startswith('https://github.com/sandialabs/gait|')]
    locked = [line for line in (ROOT / 'zeek' / 'zeek-packages.lock').read_text().splitlines()
              if line.startswith('https://github.com/sandialabs/gait|')]
    assert listed == ['https://github.com/sandialabs/gait|main||clone:share/zeek/site/gait']
    assert len(locked) == 1 and re.fullmatch(
        r'https://github\.com/sandialabs/gait\|[0-9a-f]{40}\|main\|\|clone:share/zeek/site/gait', locked[0])
