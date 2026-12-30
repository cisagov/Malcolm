"""/mapi/event must accept malformed alert.results and trigger.severity values without a 500."""

from collections import defaultdict
import os
from unittest.mock import Mock, patch

import pytest

import malcolm_utils

with patch.dict(
    os.environ, {'OPENSEARCH_URL': 'https://search.example:9200', 'OPENSEARCH_PRIMARY': 'opensearch-local'}
), patch.object(malcolm_utils, 'ParseCurlFile', return_value=defaultdict(lambda: None)), patch(
    'socket.create_connection', side_effect=AssertionError('Network access in offline tests')
):
    import project as api


@pytest.fixture(autouse=True)
def role_based_access_disabled(monkeypatch):
    monkeypatch.setitem(api.app.config, 'ROLE_BASED_ACCESS', 'false')


def post_alert(alert):
    index = Mock(return_value={'result': 'created'})
    with patch.object(api.databaseClient, 'index', new=index):
        with api.app.test_client() as client:
            url = '/' + api.app.config['MALCOLM_API_PREFIX'].strip('/') + '/event'
            response = client.post(
                url,
                json={'alert': {'alert': 'malformed-test', 'period': {'start': '2026-01-01T00:00:00Z'}, **alert}},
                headers={'X-Forwarded-User': 'analyst', 'X-Forwarded-For': '192.0.2.10'},
            )
    assert response.status_code == 200, response.data
    return index.call_args.kwargs['body']


def test_hit_count_from_alerting_results():
    body = post_alert({'results': [{'hits': {'total': {'value': 697, 'relation': 'eq'}}}]})
    assert body['event']['hits'] == 697


@pytest.mark.parametrize(
    'results',
    [
        {},
        {'x': 1},
        3,
        'many',
        [],
        ['not-a-search-response'],
        [{'hits': 'none'}],
        [{'hits': {'total': {'value': 'many'}}}],
        [{'hits': {'total': {'value': True}}}],
        [{'hits': {'total': {'value': 0}}}],
    ],
)
def test_malformed_results_are_ignored(results):
    body = post_alert({'results': results})
    assert 'hits' not in body['event']


@pytest.mark.parametrize('severity, expected', [(1, 100), ('3', 60), ('\u00b2', 40), ('high', 40)])
def test_trigger_severity(severity, expected):
    body = post_alert({'trigger': {'name': 'test trigger', 'severity': severity}})
    assert body['event']['severity'] == expected
