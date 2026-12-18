"""Zeek modbus.log func/exception names are normalized to Arkime's numeric modbus fields.

Arkime maps modbus.funccode, modbus.exccode, modbus.transactionid and modbus.unitid as long, so the Zeek string
values can't be merged into them as-is. logstash/pipelines/zeek/1300_zeek_normalize.conf translates them through
logstash/maps/modbus_zeek_func_to_funccode.yaml and modbus_zeek_exception_to_exccode.yaml instead. These tests check
the maps, mirror the pipeline's lookup (strip the _EXCEPTION suffix from func names, pass numeric exceptions through),
and check the pipeline, template and dashboard files statically, so no Logstash is needed.
"""

import json
import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
FUNC_MAP = ROOT / 'logstash' / 'maps' / 'modbus_zeek_func_to_funccode.yaml'
EXC_MAP = ROOT / 'logstash' / 'maps' / 'modbus_zeek_exception_to_exccode.yaml'
ARKIME_TEMPLATE = ROOT / 'dashboards' / 'templates' / 'composable' / 'component' / 'arkime.json'
MODBUS_DASHBOARD = ROOT / 'dashboards' / 'dashboards' / '152f29dc-51a2-4f53-93e9-6e92765567b8.json'
NORMALIZE_CONF = ROOT / 'logstash' / 'pipelines' / 'zeek' / '1300_zeek_normalize.conf'
MUTATE_CONF = ROOT / 'logstash' / 'pipelines' / 'zeek' / '1200_zeek_mutate.conf'


def load_map(path):
    data = yaml.safe_load(path.read_text(encoding='utf-8'))
    assert isinstance(data, dict), f'{path.name} did not load as a mapping'
    return {str(key): str(value) for key, value in data.items()}


@pytest.fixture(scope='module')
def func_map():
    return load_map(FUNC_MAP)


@pytest.fixture(scope='module')
def exc_map():
    return load_map(EXC_MAP)


def translate_func(func_name, mapping):
    translated = mapping.get(re.sub(r'_?EXCEPTION$', '', func_name))
    return int(translated) if translated is not None else None


def translate_exception(exception, mapping):
    if re.fullmatch(r'\d+', exception):
        return int(exception)
    translated = mapping.get(exception)
    return int(translated) if translated is not None else None


@pytest.mark.parametrize('path', [FUNC_MAP, EXC_MAP], ids=lambda p: p.stem)
def test_map_values_are_numeric(path):
    mapping = load_map(path)
    assert mapping, f'{path.name} is empty'
    non_numeric = {key: value for key, value in mapping.items() if not value.isdigit()}
    assert not non_numeric, f'{path.name} maps to non-numeric values: {non_numeric}'


@pytest.mark.parametrize(
    ('func_name', 'expected'),
    [
        ('WRITE_SINGLE_REGISTER', 6),
        ('READ_COILS_EXCEPTION', 1),
        ('MASK_WRITE_REGISTER', 22),
        ('UNKNOWN_FUTURE_FUNC', None),
    ],
)
def test_func_translation(func_map, func_name, expected):
    assert translate_func(func_name, func_map) == expected


@pytest.mark.parametrize(
    ('exception', 'expected'),
    [
        ('ILLEGAL_DATA_ADDRESS', 2),
        ('3', 3),
    ],
)
def test_exception_translation(exc_map, exception, expected):
    assert translate_exception(exception, exc_map) == expected


@pytest.mark.parametrize('field', ['funccode', 'exccode', 'transactionid', 'unitid'])
def test_arkime_template_modbus_field_is_long(field):
    template = json.loads(ARKIME_TEMPLATE.read_text(encoding='utf-8'))
    modbus = template['template']['mappings']['properties']['modbus']['properties']
    assert modbus[field]['type'] == 'long'


@pytest.mark.parametrize(
    'pattern',
    [
        r'\[modbus\]\[funccode\].*\[zeek\]\[modbus\]\[func\]',
        r'\[modbus\]\[exccode\].*\[zeek\]\[modbus\]\[exception\]',
    ],
    ids=['func', 'exception'],
)
def test_mutate_has_no_raw_modbus_merge(pattern):
    assert not re.search(pattern, MUTATE_CONF.read_text(encoding='utf-8'))


@pytest.mark.parametrize(
    'filter_id',
    [
        'translate_zeek_modbus_func_to_funccode',
        'translate_zeek_modbus_exception_to_exccode',
        'mutate_convert_zeek_modbus_transactionid',
        'mutate_convert_zeek_modbus_unitid',
    ],
)
def test_normalize_has_filter(filter_id):
    assert filter_id in NORMALIZE_CONF.read_text(encoding='utf-8')


def test_modbus_dashboard_is_valid_json():
    json.loads(MODBUS_DASHBOARD.read_text(encoding='utf-8'))
