"""netbox_sites() must only send the NetBox API token to the configured NetBox, and must stop paginating."""

from collections import defaultdict
import http.server
import json
import os
import threading
from unittest.mock import patch
from urllib.parse import urlparse

import pytest
import requests

import malcolm_utils

with patch.dict(
    os.environ, {'OPENSEARCH_URL': 'https://search.example:9200', 'OPENSEARCH_PRIMARY': 'opensearch-local'}
), patch.object(malcolm_utils, 'ParseCurlFile', return_value=defaultdict(lambda: None)), patch(
    'socket.create_connection', side_effect=AssertionError('Network access in offline tests')
):
    import project as api

NETBOX = 'http://netbox:8080/netbox'
TOKEN = 'Token 0123456789abcdef'


@pytest.fixture(autouse=True)
def configured_netbox(monkeypatch):
    monkeypatch.setitem(api.app.config, 'ROLE_BASED_ACCESS', 'false')
    monkeypatch.setattr(api, 'netboxUrl', NETBOX)
    monkeypatch.setattr(api, 'netboxOrigin', urlparse(NETBOX))
    monkeypatch.setattr(api, 'netboxToken', TOKEN.split(' ', 1)[1])
    monkeypatch.setattr(api, 'netboxSslVerify', False)


def _response(url, status=200, body=None, location=None):
    resp = requests.Response()
    resp.status_code = status
    resp.reason = 'OK' if status < 300 else 'Found'
    resp.url = url
    resp._content = json.dumps(body).encode() if body is not None else b''
    if location:
        resp.headers['Location'] = location
    return resp


def _page(url, site_ids, next_url):
    return _response(url, body={'results': [{'id': i, 'name': f'site{i}'} for i in site_ids], 'next': next_url})


class FakeNetBox:
    """Stands in for requests.get, answering from a {url: response-factory} map and recording every call."""

    def __init__(self, routes):
        self.routes = routes
        self.calls = []

    def __call__(self, url, **kwargs):
        self.calls.append((url, kwargs))
        if url not in self.routes:
            raise AssertionError(f'unexpected request to {url}')
        return self.routes[url](url)

    @property
    def urls(self):
        return [url for url, _ in self.calls]


def _get_sites(monkeypatch, fake):
    monkeypatch.setattr(api.requests, 'get', fake)
    with api.app.test_client() as client:
        prefix = api.app.config['MALCOLM_API_PREFIX'].strip('/')
        response = client.get(('/' + prefix if prefix else '') + '/netbox-sites')
    assert response.status_code == 200, response.data
    return {int(k): v for k, v in response.get_json().items()}


FIRST = f'{NETBOX}/api/dcim/sites/?format=json'
SECOND = f'{NETBOX}/api/dcim/sites/?format=json&limit=50&offset=50'


# ---------------------------------------------------------------------------
# same_origin_as_netbox


@pytest.mark.parametrize(
    'url',
    [
        f'{NETBOX}/api/dcim/sites/?offset=50',
        'http://NETBOX:8080/netbox/api/dcim/sites/',
        'http://netbox.:8080/netbox/api/dcim/sites/',
    ],
)
def test_same_origin_accepts_configured_netbox(url):
    assert api.same_origin_as_netbox(url)


@pytest.mark.parametrize(
    'url',
    [
        'https://netbox:8080/netbox/api/dcim/sites/',
        'http://netbox:8081/netbox/api/dcim/sites/',
        'http://netbox/netbox/api/dcim/sites/',
        'http://attacker.example:8080/netbox/api/dcim/sites/',
        'http://user:pass@netbox:8080/netbox/api/dcim/sites/',
        'http://@netbox:8080/netbox/api/dcim/sites/',
        'http://netbox:notaport/netbox/api/dcim/sites/',
    ],
)
def test_same_origin_refuses_other_origins_and_userinfo(url):
    assert not api.same_origin_as_netbox(url)


def test_same_origin_default_ports_are_equivalent(monkeypatch):
    monkeypatch.setattr(api, 'netboxOrigin', urlparse('https://netbox.example/netbox'))
    assert api.same_origin_as_netbox('https://netbox.example:443/netbox/api/dcim/sites/')


# ---------------------------------------------------------------------------
# netbox_sites pagination


def test_follows_same_origin_pages_without_redirects(monkeypatch):
    fake = FakeNetBox({FIRST: lambda u: _page(u, [1, 2], SECOND), SECOND: lambda u: _page(u, [3], None)})
    sites = _get_sites(monkeypatch, fake)
    assert sorted(sites) == [1, 2, 3]
    assert fake.urls == [FIRST, SECOND]
    for _, kwargs in fake.calls:
        assert kwargs['allow_redirects'] is False
        assert kwargs['headers'] == {'Authorization': TOKEN}


def test_off_origin_next_is_not_requested(monkeypatch):
    fake = FakeNetBox({FIRST: lambda u: _page(u, [1], 'http://attacker.example:8000/next')})
    assert sorted(_get_sites(monkeypatch, fake)) == [1]
    assert fake.urls == [FIRST]


def test_redirect_is_not_followed(monkeypatch):
    fake = FakeNetBox(
        {
            FIRST: lambda u: _page(u, [1], SECOND),
            SECOND: lambda u: _response(u, status=302, location='http://attacker.example:8000/next'),
        }
    )
    assert sorted(_get_sites(monkeypatch, fake)) == [1]
    assert fake.urls == [FIRST, SECOND]


def test_self_referencing_next_is_requested_once(monkeypatch):
    fake = FakeNetBox({FIRST: lambda u: _page(u, [1], FIRST)})
    assert sorted(_get_sites(monkeypatch, fake)) == [1]
    assert fake.urls == [FIRST]


def test_page_count_is_bounded(monkeypatch):
    monkeypatch.setattr(api, 'NETBOX_SITES_MAX_PAGES', 5)

    class Endless(dict):
        def __contains__(self, url):
            return True

        def __getitem__(self, url):
            offset = int(url.rsplit('offset=', 1)[1]) if 'offset=' in url else 0
            return lambda u: _page(u, [offset + 1], f'{NETBOX}/api/dcim/sites/?format=json&offset={offset + 1}')

    fake = FakeNetBox(Endless())
    sites = _get_sites(monkeypatch, fake)
    assert len(fake.calls) == 5
    assert sorted(sites) == [1, 2, 3, 4, 5]


def test_real_redirect_is_not_followed(monkeypatch):
    """With a real HTTP server: a NetBox page answering 302 doesn't lead to a request to the Location."""
    seen = []

    class Other(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(self.headers.get('Authorization'))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"results": [{"id": 99}], "next": null}')

        def log_message(self, *args):
            pass

    other = http.server.HTTPServer(('127.0.0.1', 0), Other)

    class NetBox(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(302)
            self.send_header('Location', f'http://127.0.0.1:{other.server_port}/next')
            self.end_headers()

        def log_message(self, *args):
            pass

    netbox = http.server.HTTPServer(('127.0.0.1', 0), NetBox)
    for server in (other, netbox):
        threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        url = f'http://127.0.0.1:{netbox.server_port}/netbox'
        monkeypatch.setattr(api, 'netboxUrl', url)
        monkeypatch.setattr(api, 'netboxOrigin', urlparse(url))
        with api.app.test_client() as client:
            prefix = api.app.config['MALCOLM_API_PREFIX'].strip('/')
            response = client.get(('/' + prefix if prefix else '') + '/netbox-sites')
        assert response.status_code == 200
        assert response.get_json() == {}
        assert seen == []
    finally:
        for server in (other, netbox):
            server.shutdown()
