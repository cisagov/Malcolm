#!/usr/bin/env python3
# Copyright (c) 2026 Battelle Energy Alliance, LLC. All rights reserved.
"""Guard the custom OSD plugin build against the breakage an OSD version bump causes.

These assertions are all static — they read the build definition and the plugin
sources, and never run docker or reach the network. Each one encodes a failure
that actually occurred while building this plugin against a new OSD release, so
the comments name the symptom rather than restating the rule.

What this file deliberately does NOT cover: whether the built image boots and
serves. That needs the real image and is checked by
scripts/custom-plugins-smoke-test.sh.
"""

import json
import re
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
PLUGIN_DOCKERFILE = REPO_ROOT / 'Dockerfiles/dashboards-plugins.Dockerfile'
DASHBOARDS_DOCKERFILE = REPO_ROOT / 'Dockerfiles/dashboards.Dockerfile'
BUILD_SCRIPT = REPO_ROOT / 'scripts/build.sh'
PLUGIN_ROOT = REPO_ROOT / 'dashboards/custom-plugins'

pytestmark = pytest.mark.skipif(
    not PLUGIN_DOCKERFILE.is_file(), reason='Requires Dockerfiles/dashboards-plugins.Dockerfile'
)


# A plugin directory is one with a manifest; anything else is a shared library.
# Mirrors how the Dockerfile discovers them, so this file names no plugin either.
def _plugin_dirs():
    if not PLUGIN_ROOT.is_dir():
        return []
    return sorted(d for d in PLUGIN_ROOT.iterdir() if (d / 'opensearch_dashboards.json').is_file())


def _library_dirs():
    if not PLUGIN_ROOT.is_dir():
        return []
    return sorted(
        d
        for d in PLUGIN_ROOT.iterdir()
        if d.is_dir() and (d / 'package.json').is_file() and not (d / 'opensearch_dashboards.json').is_file()
    )


# Parametrised over the discovered plugins, so a second plugin is covered
# without touching this file. A stock checkout has an empty drop-in dir by
# design, hence the skip rather than a failure.
def _plugin_params():
    plugins = _plugin_dirs()
    if not plugins:
        return [pytest.param(None, marks=pytest.mark.skip(reason='No plugin under dashboards/custom-plugins'))]
    return [pytest.param(p, id=p.name) for p in plugins]


def _dependency_dir_params():
    directories = _plugin_dirs() + _library_dirs()
    if not directories:
        return [pytest.param(None, marks=pytest.mark.skip(reason='No plugin under dashboards/custom-plugins'))]
    return [pytest.param(d, id=d.name) for d in directories]


@pytest.fixture(scope='module')
def dockerfile():
    return PLUGIN_DOCKERFILE.read_text(encoding='utf-8')


@pytest.fixture(scope='module')
def build_script():
    return BUILD_SCRIPT.read_text(encoding='utf-8') if BUILD_SCRIPT.is_file() else ''


def test_osd_and_node_versions_are_pinned_together(dockerfile):
    # The plugin is compiled on the Node the target OSD image ships, because
    # OSD's engines bound it (<23) and @babel/eslint-parser 8 needs >=22.18.
    # A bare OSD bump that leaves NODE_VERSION behind fails at yarn bootstrap
    # with "engine node is incompatible", far from the line that caused it.
    osd = re.search(r'^ARG OSD_VERSION=(\S+)', dockerfile, re.M)
    node = re.search(r'^ARG NODE_VERSION=(\S+)', dockerfile, re.M)
    assert osd, 'OSD_VERSION must be a pinned ARG, not inherited'
    assert node, 'NODE_VERSION must be a pinned ARG, not inherited'
    assert re.fullmatch(r'\d+\.\d+\.\d+', osd.group(1)), 'OSD_VERSION must be an exact version'
    assert re.fullmatch(r'\d+\.\d+\.\d+', node.group(1)), 'NODE_VERSION must be an exact version'


def test_osd_source_is_cloned_at_the_pinned_version(dockerfile):
    # Stage 1 needs OSD *source*: the runtime image ships no optimizer, no
    # rspack/babel and no TypeScript, so plugins cannot be bundled from it.
    # The clone must follow OSD_VERSION or the plugin is compiled against a
    # different OSD than it will run on.
    assert 'git clone' in dockerfile
    assert re.search(
        r'git clone[^\n]*--branch \$\{?OSD_VERSION\}?', dockerfile
    ), 'the OSD clone must be pinned to ${OSD_VERSION}'


def test_runtime_stage_overlays_the_dashboards_image(dockerfile):
    # Stage 2 must inherit the image dashboards.Dockerfile built, not
    # re-implement it. A hand-copied runtime stage silently fell behind
    # upstream once: the image shipped without the keepalive-finish-fix
    # NODE_OPTIONS shim, whose absence lets a leaked socket kill OSD.
    assert 'FROM ${DASHBOARDS_IMAGE}' in dockerfile
    assert (
        'FROM opensearchproject/opensearch-dashboards' not in dockerfile
    ), 'stage 2 must overlay the Malcolm dashboards image, not a bare OSD image'


def test_dashboards_dockerfile_is_not_modified_by_the_plugin_build():
    # The plugin build must be additive. If it needed changes to the base
    # recipe, --pull-base (which substitutes the published image) would
    # silently produce a different result than building locally.
    if not DASHBOARDS_DOCKERFILE.is_file():
        pytest.skip('Requires Dockerfiles/dashboards.Dockerfile')
    base = DASHBOARDS_DOCKERFILE.read_text(encoding='utf-8')
    assert 'custom-plugins' not in base
    assert 'dashboards-plugins' not in base


# Each of these fails the build on a specific symptom seen for real. They are
# the difference between a red build and an image that is green but subtly
# wrong, so losing one is a regression in its own right.
@pytest.mark.parametrize(
    'needle,symptom',
    [
        ('server/index.js', 'a server require that resolves only in the dev tree (OSD died at startup)'),
        ('opensearch-dashboards-plugin list', 'a plugin present on disk but not discovered by OSD'),
        ('osd-deps.baseline', "a plugin install moving OSD's own dependency versions"),
        ('package-lock.json', 'dependencies declared without a lockfile to pin them'),
        ('no plugin manifest found', 'an empty drop-in dir shipping a vanilla image unnoticed'),
    ],
)
def test_build_guard_is_present(dockerfile, needle, symptom):
    assert needle in dockerfile, f'lost the guard for: {symptom}'


def test_npm_ci_flags_match_how_the_lockfile_was_generated(dockerfile):
    # npm ci installs peers unless told otherwise, then fails EUSAGE against a
    # lockfile generated with --legacy-peer-deps, listing every peer as
    # "missing". The plugin declares react/@elastic/eui as peers because the
    # platform supplies them, so the flag is required on both sides.
    #
    # Only real invocations: "npm ci" also appears in that file's comments and
    # in error messages, which carry no flags and must not be matched.
    installs = [
        line.strip()
        for line in dockerfile.splitlines()
        if 'npm ci ' in line and not line.lstrip().startswith('#') and 'echo ' not in line
    ]
    assert installs, 'the build must install plugin dependencies with npm ci'
    for cmd in installs:
        assert '--legacy-peer-deps' in cmd, cmd
        assert '--ignore-scripts' in cmd, cmd
        assert '--omit=dev' in cmd, cmd


def test_shared_libraries_are_compiled_before_being_copied(dockerfile):
    # Node cannot require TypeScript. The library has to be compiled in its own
    # directory and then copied into each plugin's node_modules; doing it in the
    # other order ships .ts and OSD dies with "Cannot find module".
    tsc_at = dockerfile.find('tsconfig.server.json')
    copy_at = dockerfile.find('node_modules/${name}')
    if tsc_at == -1 or copy_at == -1:
        pytest.skip('no shared-library step in this Dockerfile')
    assert tsc_at < copy_at, 'compile the shared library before copying it'


def test_pull_base_is_opt_in(build_script):
    # Substituting the published base for a locally built one is only safe while
    # dashboards.Dockerfile is unmodified, so it must never be the default.
    if '--pull-base' not in build_script:
        pytest.skip('build.sh has no --pull-base flag')
    assert re.search(r'MALCOLM_PULL_BASE="\$\{MALCOLM_PULL_BASE:-false\}"', build_script)
    assert re.search(r'MALCOLM_CUSTOM_PLUGINS="\$\{MALCOLM_CUSTOM_PLUGINS:-false\}"', build_script)


@pytest.mark.parametrize('plugin', _plugin_params())
def test_manifest_declares_the_version_sentinel(plugin):
    # "opensearchDashboards" is OSD's ALWAYS_COMPATIBLE_VERSION sentinel. A
    # pinned version instead means OSD logs a warning and skips the plugin on
    # the next bump — a green build with the plugin silently absent.
    manifest = json.loads((plugin / 'opensearch_dashboards.json').read_text(encoding='utf-8'))
    assert manifest.get('opensearchDashboardsVersion') == 'opensearchDashboards'


@pytest.mark.parametrize('directory', _dependency_dir_params())
def test_runtime_dependencies_are_exactly_pinned_and_locked(directory):
    # A floating transitive is a supply-chain hole: these are webpack-bundled
    # into the shipped chunks, so they execute in the browser. jspdf 2.5.1
    # carried a critical path-traversal advisory and pulled a dompurify with 19
    # XSS advisories, both of which a caret range would have re-admitted.
    package = json.loads((directory / 'package.json').read_text(encoding='utf-8'))
    deps = package.get('dependencies') or {}
    if not deps:
        pytest.skip(f'{directory.name} declares no runtime dependencies')
    assert (directory / 'package-lock.json').is_file(), 'dependencies need a lockfile for npm ci to install'
    for name, spec in deps.items():
        assert re.fullmatch(r'\d+\.\d+\.\d+', spec), f'{name} must be exactly pinned, got {spec}'


@pytest.mark.parametrize('plugin', _plugin_params())
def test_server_code_imports_shared_libraries_by_bare_specifier(plugin):
    # tsc emits server code as plain CommonJS and never rewrites specifiers, so
    # a relative import reaching outside the plugin survives into the shipped
    # JS and resolves to nothing — only plugin dirs ship. This is the exact
    # crash: Cannot find module '../../../<lib>/template/schema'.
    libraries = {d.name for d in _library_dirs()}
    if not libraries:
        pytest.skip('no shared libraries to check')
    for source in (plugin / 'server').rglob('*.ts'):
        for line in source.read_text(encoding='utf-8').splitlines():
            match = re.match(r"\s*import .*? from '(\.\./[^']*)'", line)
            if not match:
                continue
            target = match.group(1)
            assert not any(
                lib in target for lib in libraries
            ), f"{source.relative_to(REPO_ROOT)}: import a shared library by bare specifier, not {target}"
