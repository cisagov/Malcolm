#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Testing a remote OpenSearch/Elasticsearch account with what was just entered."""

import base64
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock

import pytest

from scripts.installer.core.config_item import META_ACTION
from scripts.installer.core.malcolm_config import MalcolmConfig
from scripts.installer.ui.shared import prompt_utils
from scripts.malcolm_auth import check_opensearch_connection
from scripts.malcolm_common import test_http_connection as http_check

GOOD = base64.b64encode(b"malcolm:s3cret").decode()


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.headers.get("Authorization") == f"Basic {GOOD}":
            self.send_response(200)
        else:
            self.send_response(401)
        self.end_headers()
        self.wfile.write(b"{}")

    def log_message(self, *args):
        pass


@pytest.fixture(scope="module")
def server_url():
    server = HTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()


def test_connection_results(server_url):
    ok, message = check_opensearch_connection(server_url, "malcolm", "s3cret", False)
    assert ok and "200" in message
    ok, message = check_opensearch_connection(server_url, "malcolm", "wrong", False)
    assert not ok and "refused the username and password" in message
    assert check_opensearch_connection("", "malcolm", "s3cret", False) == (False, "No URL is set")


def test_unreachable_and_invalid():
    ok, message = check_opensearch_connection("http://127.0.0.1:9", "u", "p", False, timeout=2)
    assert not ok and "Couldn't connect" in message
    assert http_check(url="not a url")[1] == "Not a valid URL"


def _hedgehog(server_url):
    cfg = MalcolmConfig()
    cfg.set_value("malcolmProfile", "hedgehog")
    cfg.set_value("opensearchPrimaryUrl", server_url)
    cfg.set_value("opensearchPrimaryUsername", "malcolm")
    return cfg


def test_action_uses_what_was_just_entered(server_url):
    cfg = _hedgehog(server_url)
    action = cfg.get_item("opensearchPrimaryPassword").metadata[META_ACTION]
    assert action["label"] == "Test Connection"
    assert action["run"](cfg, {"opensearchPrimaryPassword": "s3cret"})[0]
    assert not action["run"](cfg, None)[0]  # nothing set yet
    cfg.set_value("opensearchPrimaryPassword", "s3cret")
    assert action["run"](cfg, None)[0]


def _prompt(cfg, typed, yes_no):
    replies = iter(yes_no)
    asked, shown = [], []

    def yes_or_no(question, **kwargs):
        asked.append(question)
        return next(replies)

    with mock.patch.object(prompt_utils, "InstallerAskForPassword", return_value=typed), mock.patch.object(
        prompt_utils, "InstallerYesOrNo", side_effect=yes_or_no
    ), mock.patch.object(prompt_utils, "InstallerDisplayMessage", side_effect=lambda m, **kw: shown.append(m)):
        result = prompt_utils.prompt_config_item_value(
            ui_mode=0, config_item=cfg.get_item("opensearchPrimaryPassword"), malcolm_config=cfg
        )
    return result, asked, shown


def test_prompt_offers_the_test(server_url):
    result, asked, shown = _prompt(_hedgehog(server_url), "s3cret", [True])
    assert result == "s3cret"
    assert asked == ["Test Connection now?"]
    assert shown and "Connected" in shown[0]


def test_prompt_failed_test_can_discard_or_keep(server_url):
    cfg = _hedgehog(server_url)
    result, asked, _ = _prompt(cfg, "wrong", [True, False])
    assert result is None and "Keep the new" in asked[1]
    result, _, _ = _prompt(cfg, "wrong", [True, True])
    assert result == "wrong"


def test_prompt_test_can_be_skipped(server_url):
    result, asked, shown = _prompt(_hedgehog(server_url), "wrong", [False])
    assert result == "wrong" and len(asked) == 1 and not shown


def test_no_test_without_a_new_value(server_url):
    cfg = _hedgehog(server_url)
    cfg.set_value("opensearchPrimaryPassword", "s3cret")
    # without interaction the prompt hands back the current value
    result, asked, _ = _prompt(cfg, "s3cret", [])
    assert result == "s3cret" and asked == []
