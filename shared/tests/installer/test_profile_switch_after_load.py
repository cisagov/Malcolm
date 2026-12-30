#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Switching to the Malcolm profile starts it out with its own OpenSearch, including from a Hedgehog
configuration that was saved and loaded again, whose remote store nobody chose for Malcolm."""

import os

import pytest

from scripts.installer.core.malcolm_config import MalcolmConfig
from scripts.installer.configs.constants.configuration_item_keys import (
    KEY_CONFIG_ITEM_ARKIME_WISE_URL,
    KEY_CONFIG_ITEM_CAPTURE_LIVE_NETWORK_TRAFFIC,
    KEY_CONFIG_ITEM_LIVE_ARKIME,
    KEY_CONFIG_ITEM_MALCOLM_PROFILE,
    KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_MODE,
    KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_URL,
    KEY_CONFIG_ITEM_REMOTE_MALCOLM_HOST,
)
from scripts.installer.configs.constants.constants import LOCAL_ARKIME_WISE_URL
from scripts.installer.configs.constants.enums import SearchEngineMode
from scripts.malcolm_constants import PROFILE_HEDGEHOG, PROFILE_MALCOLM

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
TEMPLATES = os.path.join(REPO_ROOT, "config")
LOCAL = SearchEngineMode.OPENSEARCH_LOCAL.value
REMOTE = SearchEngineMode.OPENSEARCH_REMOTE.value


def _saved_and_loaded(cfg, tmp_path):
    cfg.generate_env_files(str(tmp_path), templates_dir=TEMPLATES)
    loaded = MalcolmConfig()
    loaded.load_from_env_files(str(tmp_path))
    return loaded


def _saved_hedgehog(tmp_path, live_capture):
    cfg = MalcolmConfig()
    cfg.set_value(KEY_CONFIG_ITEM_MALCOLM_PROFILE, PROFILE_HEDGEHOG)
    cfg.set_value(KEY_CONFIG_ITEM_REMOTE_MALCOLM_HOST, "192.168.122.5")
    if live_capture:
        cfg.set_value(KEY_CONFIG_ITEM_CAPTURE_LIVE_NETWORK_TRAFFIC, True)
    loaded = _saved_and_loaded(cfg, tmp_path)
    assert loaded.get_value(KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_MODE) == REMOTE
    return loaded


@pytest.mark.parametrize("live_capture", [False, True])
def test_saved_hedgehog_switched_to_malcolm_uses_local_opensearch(tmp_path, live_capture):
    cfg = _saved_hedgehog(tmp_path, live_capture)
    cfg.set_value(KEY_CONFIG_ITEM_MALCOLM_PROFILE, PROFILE_MALCOLM)

    assert cfg.get_value(KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_MODE) == LOCAL
    assert "192.168.122.5" not in str(cfg.get_value(KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_URL))


def test_saved_hedgehog_switched_to_malcolm_drops_arkime_live_capture(tmp_path):
    cfg = _saved_hedgehog(tmp_path, live_capture=True)
    assert cfg.get_value(KEY_CONFIG_ITEM_LIVE_ARKIME) is True
    cfg.set_value(KEY_CONFIG_ITEM_MALCOLM_PROFILE, PROFILE_MALCOLM)

    # Arkime doesn't capture live traffic itself for Malcolm with local OpenSearch, so it can't stay
    #   on (hidden), and WISE goes back to Malcolm's own
    assert cfg.get_value(KEY_CONFIG_ITEM_LIVE_ARKIME) is False
    assert cfg.get_value(KEY_CONFIG_ITEM_ARKIME_WISE_URL) == LOCAL_ARKIME_WISE_URL


def test_switching_profiles_in_one_session_resets_a_chosen_remote_store():
    # like NetBox mode: a switch to Malcolm starts from Malcolm's defaults
    cfg = MalcolmConfig()
    cfg.set_value(KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_MODE, REMOTE)
    cfg.set_value(KEY_CONFIG_ITEM_MALCOLM_PROFILE, PROFILE_HEDGEHOG)
    cfg.set_value(KEY_CONFIG_ITEM_MALCOLM_PROFILE, PROFILE_MALCOLM)

    assert cfg.get_value(KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_MODE) == LOCAL


def test_loading_a_malcolm_config_keeps_its_remote_store(tmp_path):
    # the forced cascade runs on a profile change, not on a load
    cfg = MalcolmConfig()
    cfg.set_value(KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_MODE, REMOTE)
    cfg.set_value(KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_URL, "https://opensearch.example.org:9200")
    cfg.set_value(KEY_CONFIG_ITEM_CAPTURE_LIVE_NETWORK_TRAFFIC, True)
    assert cfg.get_value(KEY_CONFIG_ITEM_LIVE_ARKIME) is True

    loaded = _saved_and_loaded(cfg, tmp_path)

    assert loaded.get_value(KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_MODE) == REMOTE
    assert loaded.get_value(KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_URL) == "https://opensearch.example.org:9200"
    assert loaded.get_value(KEY_CONFIG_ITEM_LIVE_ARKIME) is True
