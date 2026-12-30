#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Startup reads compose files cheaply: the version comes from a scan of the image lines, and a
parsed compose file is cached so the installer doesn't parse the same file twice."""

import os
from pathlib import Path

import pytest

from scripts import malcolm_common
from scripts.malcolm_common import ComposeImageReferences, LoadComposeYamlSafe, YAMLDynamic

COMPOSE_FILE = Path(__file__).resolve().parents[3] / "docker-compose.yml"


def test_image_scan_matches_a_full_parse():
    yaml = YAMLDynamic()
    with open(COMPOSE_FILE) as f:
        parsed = yaml.YAML(typ="safe", pure=True).load(f)
    from_parse = sorted(
        service["image"] for service in parsed.get("services", {}).values() if service.get("image")
    )
    assert sorted(ComposeImageReferences(COMPOSE_FILE.read_text())) == from_parse


@pytest.mark.parametrize(
    "line, ref",
    [
        ("    image: ghcr.io/idaholab/malcolm/zeek:26.12.0", "ghcr.io/idaholab/malcolm/zeek:26.12.0"),
        ('    image: "ghcr.io/idaholab/malcolm/zeek:26.12.0"', "ghcr.io/idaholab/malcolm/zeek:26.12.0"),
        ("    image: 'ghcr.io/x/malcolm/arkime:26.12.0'  # pinned", "ghcr.io/x/malcolm/arkime:26.12.0"),
        ("    image: ghcr.io/x/malcolm/nginx:26.12.0@sha256:abc", "ghcr.io/x/malcolm/nginx:26.12.0@sha256:abc"),
    ],
)
def test_image_line_forms(line, ref):
    assert ComposeImageReferences(f"services:\n  svc:\n{line}\n") == [ref]


def test_commented_out_image_lines_are_ignored():
    assert ComposeImageReferences("services:\n  svc:\n    # image: ghcr.io/x/malcolm/old:1.0.0\n") == []


def test_cached_parse_is_reused_until_the_file_changes(tmp_path, monkeypatch):
    compose = tmp_path / "docker-compose.yml"
    compose.write_text("services:\n  a:\n    image: one\n")
    parses = []
    real_yaml = YAMLDynamic()

    class CountingYAML:
        def __init__(self, **kwargs):
            self._yaml = real_yaml.YAML(**kwargs)

        def load(self, stream):
            parses.append(1)
            return self._yaml.load(stream)

    class FakeModule:
        YAML = CountingYAML

    monkeypatch.setattr(malcolm_common, "YAMLDynamic", lambda *a, **k: FakeModule)
    monkeypatch.setattr(malcolm_common, "_SAFE_YAML_CACHE", {})

    first = LoadComposeYamlSafe(str(compose))
    first["services"]["a"]["image"] = "changed by a caller"
    second = LoadComposeYamlSafe(str(compose))
    assert second == {"services": {"a": {"image": "one"}}}  # callers get their own copy
    assert len(parses) == 1

    compose.write_text("services:\n  a:\n    image: two\n")
    stat = os.stat(compose)
    os.utime(compose, ns=(stat.st_atime_ns, stat.st_mtime_ns + 1_000_000_000))
    assert LoadComposeYamlSafe(str(compose))["services"]["a"]["image"] == "two"
    assert len(parses) == 2
