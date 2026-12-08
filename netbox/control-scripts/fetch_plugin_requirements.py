#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# Copyright (c) 2026 Battelle Energy Alliance, LLC.  All rights reserved.

# Works out what NetBox custom plugins need (runtime dependencies plus build backends) beyond
#   what is already installed for NetBox, and saves wheels for those packages so they can be
#   installed without network access.
#
# netbox_install_plugins.py calls fetch_requirements() at startup when
#   NETBOX_PLUGINS_FETCH_REQUIREMENTS is true. For offline deployments, run this script on a
#   machine with network access, from the Malcolm directory, using the same NetBox image you'll
#   deploy on the same CPU architecture. Wheels are saved into ./netbox/custom-plugins/requirements:
#
#   NETBOX_IMAGE="$(awk '/image:.*\/netbox:/ {print $2; exit}' docker-compose.yml)"
#   docker run --rm --entrypoint /opt/netbox/venv/bin/python \
#     -u "$(id -u):$(id -g)" -e HOME=/tmp \
#     -v "$PWD/netbox/custom-plugins:/opt/netbox-custom-plugins" \
#     "$NETBOX_IMAGE" \
#     /usr/local/bin/fetch_plugin_requirements.py

import argparse
import json
import logging
import os
import shutil
import subprocess
import sys
import tempfile
import tomllib

from packaging.utils import InvalidWheelFilename, canonicalize_name, parse_wheel_filename
from packaging.version import Version

logger = logging.getLogger("fetch_plugin_requirements")


def run_pip(python, *args):
    cmd = [python, "-m", "pip", "--disable-pip-version-check", "--no-input", *args]
    logger.info("running: %s", " ".join(cmd))
    result = subprocess.run(cmd, capture_output=True, text=True)
    output = [line for line in (result.stdout + result.stderr).splitlines() if line.strip()]
    for line in output:
        logger.debug("pip: %s", line)
    if result.returncode != 0:
        raise RuntimeError(f"pip exited with {result.returncode}: {' / '.join(output[-5:])}")
    return result.stdout


def build_requires(sourceDir):
    # Source trees are built offline without build isolation, so their build backend has to be
    #   installed too. No pyproject.toml, or no [build-system] table, means setuptools.
    pyproject = os.path.join(sourceDir, "pyproject.toml")
    if not os.path.isfile(pyproject):
        return []
    with open(pyproject, "rb") as f:
        return tomllib.load(f).get("build-system", {}).get("requires", [])


def subdirectories(parentDir, exclude=()):
    if not os.path.isdir(parentDir):
        return []
    return sorted(
        entry.path
        for entry in os.scandir(parentDir)
        if entry.is_dir() and entry.name not in exclude and not entry.name.startswith(".")
    )


def local_wheels(wheelDir):
    """Return {package name: {version: wheel path}} for the wheels directly under wheelDir."""
    wheels = {}
    if os.path.isdir(wheelDir):
        for entry in os.scandir(wheelDir):
            if entry.is_file() and entry.name.endswith(".whl"):
                try:
                    name, version, _, _ = parse_wheel_filename(entry.name)
                except InvalidWheelFilename:
                    logger.warning("skipping %s: not a valid wheel filename", entry.path)
                    continue
                wheels.setdefault(name, {})[version] = entry.path
    return wheels


def fetch_requirements(python, pluginsDir, wheelDir, pip_args=()):
    """Save wheels into wheelDir for whatever the plugins in pluginsDir, and the source trees and
    wheels in its "requirements" subdirectory, need beyond what is installed for python. Wheels
    already in "requirements" count as available. Returns {package name: version} for the wheels
    saved."""
    requirementsDir = os.path.join(pluginsDir, "requirements")
    sourceDirs = {
        "plugins": subdirectories(pluginsDir, exclude=("requirements",)),
        "requirements": subdirectories(requirementsDir),
    }
    # Wheels in "requirements" are resolved too, so their own dependencies get fetched. Only the
    #   newest version of each is used, since asking pip for two versions of one package fails.
    providedWheels = local_wheels(requirementsDir)
    wheelTargets = sorted(versions[max(versions)] for versions in providedWheels.values())
    if not (any(sourceDirs.values()) or wheelTargets):
        logger.info("no plugins or requirements found under %s", pluginsDir)
        return {}
    os.makedirs(wheelDir, exist_ok=True)

    # Packages that live in the custom packages directory (where netbox_install_plugins.py puts
    #   things) can be upgraded there; anything else belongs to NetBox's own venv.
    customPackagesPath = os.path.realpath(os.getenv("NETBOX_CUSTOM_VENV_PACKAGES_PATH", "/opt/netbox-custom-python"))
    installedPackages = {
        canonicalize_name(p["name"]): p
        for p in json.loads(run_pip(python, "list", "--format", "json", "--verbose", *pip_args))
    }

    def venv_version(name):
        # Another version of something in NetBox's own venv would land in the custom packages
        #   directory, which comes after the venv on sys.path, so the venv's copy would still win.
        installed = installedPackages.get(name)
        if installed and (os.path.realpath(installed.get("location", "")) != customPackagesPath):
            return Version(installed["version"])
        return None

    # netbox_install_plugins.py skips a provided wheel when the installed version is the same or
    #   newer, so only a newer wheel ends up shadowed.
    for name, versions in sorted(providedWheels.items()):
        if (venv_version(name) is not None) and (venv_version(name) < max(versions)):
            logger.warning(
                "%s is newer than the %s in NetBox's venv, which will shadow it",
                os.path.basename(versions[max(versions)]),
                installedPackages[name]["version"],
            )

    with tempfile.TemporaryDirectory() as tmpDir:
        # Work from copies so building metadata doesn't write into the source trees, which may be
        #   read-only. .git is kept for packages that version themselves with setuptools-scm.
        copies = []
        buildReqs = set()
        for kind, dirs in sourceDirs.items():
            for sourceDir in dirs:
                copy = os.path.join(tmpDir, kind, os.path.basename(sourceDir))
                shutil.copytree(sourceDir, copy, symlinks=True)
                copies.append(copy)
                buildReqs.update(build_requires(sourceDir))
        logger.info("source directories: %s", [os.path.relpath(c, tmpDir) for c in copies])
        logger.info("wheels: %s", [os.path.basename(w) for w in wheelTargets])
        logger.info("build requirements: %s", sorted(buildReqs))

        # Resolve everything together. Without --target, pip counts what is already installed, so
        #   the report lists only what is missing.
        reportFile = os.path.join(tmpDir, "report.json")
        cmd = ["install", "--dry-run", "--quiet", "--report", reportFile, *pip_args]
        if os.path.isdir(requirementsDir):
            cmd.extend(["--find-links", requirementsDir])
        run_pip(python, *cmd, *copies, *wheelTargets, *sorted(buildReqs))
        with open(reportFile) as f:
            report = json.load(f)

    # Skip the source trees themselves, and anything a wheel already in "requirements" provides
    #   (pip may report the same version from the index instead, so match on name and version).
    needed = {}
    for item in report.get("install", []):
        if "dir_info" in item.get("download_info", {}):
            continue
        name = canonicalize_name(item["metadata"]["name"])
        version = item["metadata"]["version"]
        if Version(version) not in providedWheels.get(name, {}):
            needed[name] = version

    if not needed:
        logger.info("nothing to fetch, all requirements are already available")
        return needed

    for name, version in sorted(needed.items()):
        if (venv_version(name) is not None) and (venv_version(name) != Version(version)):
            logger.warning(
                "%s %s is required but NetBox's venv has %s, which will shadow it",
                name,
                version,
                installedPackages[name]["version"],
            )

    # Remove older wheels of the same packages so a rerun doesn't leave two versions behind.
    for entry in os.scandir(wheelDir):
        if entry.is_file() and entry.name.endswith(".whl"):
            try:
                name = parse_wheel_filename(entry.name)[0]
            except InvalidWheelFilename:
                continue
            if name in needed:
                os.remove(entry.path)

    # pip wheel downloads a published wheel when there is one and builds one otherwise.
    specs = [f"{name}=={version}" for name, version in sorted(needed.items())]
    run_pip(python, "wheel", "--no-deps", "--wheel-dir", wheelDir, *pip_args, *specs)
    logger.info("saved wheels for: %s", sorted(needed))
    return needed


def main():
    parser = argparse.ArgumentParser(description="Save wheels for NetBox custom plugin requirements")
    parser.add_argument("--plugins", default=os.getenv("NETBOX_CUSTOM_PLUGINS_PATH", "/opt/netbox-custom-plugins"))
    parser.add_argument("--python", default="/opt/netbox/venv/bin/python")
    parser.add_argument("--wheel-dir", help="where to save wheels (default: <plugins>/requirements)")
    parser.add_argument("--verbose", "-v", action="store_true", help="show pip's output")
    args = parser.parse_args()
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO, format="%(levelname)s %(message)s")

    try:
        fetch_requirements(args.python, args.plugins, args.wheel_dir or os.path.join(args.plugins, "requirements"))
    except Exception as e:
        logger.error("%s: %s", type(e).__name__, e)
        sys.exit(1)


if __name__ == "__main__":
    main()
