#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Index pruning (OPENSEARCH_INDEX_SIZE_PRUNE_LIMIT) survives a save and reload whatever Arkime's PCAP
management is set to. "Clean up old indices" has no variable of its own, so the threshold brings it
back on load."""

import os

from scripts.installer.core.malcolm_config import MalcolmConfig

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
TEMPLATES = os.path.join(REPO_ROOT, "config")
ARTIFACTS = "cleanUpOldArtifacts"
INDICES = "cleanUpOldIndices"
THRESHOLD = "indexPruneThreshold"
ARKIME_PCAP = "arkimeManagePCAP"


def _round_trip(cfg, tmp_path):
    cfg.generate_env_files(str(tmp_path), templates_dir=TEMPLATES)
    loaded = MalcolmConfig()
    loaded.load_from_env_files(str(tmp_path))
    return loaded


def _written_limit(tmp_path):
    for line in (tmp_path / "dashboards-helper.env").read_text().splitlines():
        if line.startswith("OPENSEARCH_INDEX_SIZE_PRUNE_LIMIT="):
            return line.split("=", 1)[1]
    raise AssertionError("OPENSEARCH_INDEX_SIZE_PRUNE_LIMIT not written")


def test_threshold_survives_with_arkime_pcap_management_off(tmp_path):
    cfg = MalcolmConfig()
    cfg.set_value(ARTIFACTS, True)
    cfg.set_value(ARKIME_PCAP, False)
    cfg.set_value(THRESHOLD, "500g")

    loaded = _round_trip(cfg, tmp_path)
    assert _written_limit(tmp_path) == "500g"

    assert loaded.get_value(THRESHOLD) == "500g"
    assert loaded.get_value(INDICES) is True
    assert loaded.get_value(ARTIFACTS) is True
    assert loaded.get_value(ARKIME_PCAP) is False

    # and it's written again by the next save
    second = tmp_path / "second"
    second.mkdir()
    loaded.generate_env_files(str(second), templates_dir=TEMPLATES)
    assert _written_limit(second) == "500g"


def test_no_threshold_leaves_index_cleanup_to_the_rules(tmp_path):
    cfg = MalcolmConfig()
    cfg.set_value(ARKIME_PCAP, False)
    assert cfg.get_value(THRESHOLD) in ("", None)

    loaded = _round_trip(cfg, tmp_path)

    assert _written_limit(tmp_path) == "0"
    assert loaded.get_value(THRESHOLD) in ("", None)
    assert loaded.get_value(INDICES) is False
    assert loaded.get_value(ARTIFACTS) is False
