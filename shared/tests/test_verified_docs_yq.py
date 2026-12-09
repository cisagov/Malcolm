"""Tests for fail-closed documentation-build yq fallback downloads."""

import hashlib
import os
import re
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
INSTALLER = ROOT / "scripts/install-verified-docs-yq.sh"
DOCS_BUILD = ROOT / "scripts/documentation_build.sh"
CHECKSUMS = ROOT / "shared/pins/binaries.sha256"
PINNED_VERSION = re.search(
    r'^YQ_VERSION="([0-9]+\.[0-9]+\.[0-9]+)"$', INSTALLER.read_text(), re.MULTILINE
).group(1)


class TestVerifiedDocsYq(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.binary = self.root / "yq"
        self.binary.write_bytes(b"previously installed executable")
        self.source = self.root / "download"
        self.manifest = self.root / "manifest.sha256"
        self.log = self.root / "curl.log"
        self.bin = self.root / "bin"
        self.bin.mkdir()
        curl = self.bin / "curl"
        curl.write_text(
            "#!/bin/sh\n"
            "set -eu\n"
            'printf "%s\\n" "$*" >> "$MOCK_CURL_LOG"\n'
            'if [ "$MOCK_CURL_FAIL" = "1" ]; then exit 22; fi\n'
            'while [ "$#" -gt 0 ]; do\n'
            '  if [ "$1" = "-o" ]; then shift; output="$1"; fi\n'
            "  shift\n"
            "done\n"
            'cp "$MOCK_DOWNLOAD_SOURCE" "$output"\n',
            encoding="utf-8",
        )
        curl.chmod(0o755)
        uname = self.bin / "uname"
        uname.write_text(
            "#!/bin/sh\n"
            'case "$1" in\n'
            '  -s) printf "%s\\n" "$MOCK_OS" ;;\n'
            '  -m) printf "%s\\n" "$MOCK_ARCH" ;;\n'
            "esac\n",
            encoding="utf-8",
        )
        uname.chmod(0o755)

    def run_installer(
        self,
        system="Linux",
        arch="x86_64",
        *,
        body=b"fixture yq executable",
        digest=None,
        curl_error=False,
        absent_manifest=False,
        use_defaults=False,
    ):
        self.source.write_bytes(body)
        asset = (
            "yq_"
            + system.lower()
            + "_"
            + ("amd64" if arch in ("x86_64", "amd64") else "arm64")
        )
        sha = hashlib.sha256(body).hexdigest() if digest is None else digest
        key = f"yq_{PINNED_VERSION}_{asset[3:]}"
        if not self.manifest.exists() and not absent_manifest:
            self.manifest.write_text(f"{sha}  {key}\n", encoding="utf-8")
        env = os.environ.copy()
        env.update(
            PATH=str(self.bin) + os.pathsep + env["PATH"],
            MOCK_OS=system,
            MOCK_ARCH=arch,
            MOCK_CURL_LOG=str(self.log),
            MOCK_CURL_FAIL="1" if curl_error else "0",
            MOCK_DOWNLOAD_SOURCE=str(self.source),
        )
        command = [
            "sh",
            str(INSTALLER),
            str(self.binary),
            str(self.manifest),
            f"https://example.invalid/yq/v{PINNED_VERSION}",
        ]
        if use_defaults:
            scripts = self.root / "scripts"
            scripts.mkdir()
            installer = scripts / INSTALLER.name
            installer.write_bytes(INSTALLER.read_bytes())
            manifest = self.root / "shared/pins/binaries.sha256"
            manifest.parent.mkdir(parents=True)
            manifest.write_bytes(self.manifest.read_bytes())
            command = ["sh", str(installer), str(self.binary)]
        result = subprocess.run(
            command,
            env=env,
            text=True,
            capture_output=True,
            timeout=15,
            check=False,
        )
        return result

    def assert_kept_original(self):
        self.assertEqual(self.binary.read_bytes(), b"previously installed executable")
        self.assertEqual(list(self.root.glob("yq.tmp.*")), [])

    def test_both_linux_architectures(self):
        for arch, asset in (
            ("x86_64", "yq_linux_amd64"),
            ("aarch64", "yq_linux_arm64"),
        ):
            with self.subTest(arch=arch):
                if self.manifest.exists():
                    self.manifest.unlink()
                result = self.run_installer(arch=arch)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(asset, result.stderr)
                self.assertIn(asset, self.log.read_text())
                self.assertEqual(self.binary.read_bytes(), b"fixture yq executable")
                self.assertTrue(self.binary.stat().st_mode & stat.S_IXUSR)
                self.binary.write_bytes(b"previously installed executable")

    def test_darwin_intel_and_apple_silicon(self):
        for arch, asset in (
            ("x86_64", "yq_darwin_amd64"),
            ("arm64", "yq_darwin_arm64"),
        ):
            with self.subTest(arch=arch):
                if self.manifest.exists():
                    self.manifest.unlink()
                result = self.run_installer(system="Darwin", arch=arch)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(asset, self.log.read_text())
                self.binary.write_bytes(b"previously installed executable")

    def test_bad_digest_cannot_overwrite_existing_binary(self):
        result = self.run_installer(digest="a" * 64)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("SHA256 verification failed", result.stderr)
        self.assert_kept_original()

    def test_network_failure_cannot_replace_existing_binary(self):
        result = self.run_installer(curl_error=True)
        self.assertNotEqual(result.returncode, 0)
        self.assert_kept_original()

    def test_unknown_platform_is_rejected_without_fetching(self):
        result = self.run_installer(system="FreeBSD")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Unsupported yq platform", result.stderr)
        self.assertFalse(self.log.exists())
        self.assert_kept_original()

    def test_unknown_cpu_is_rejected_without_fetching(self):
        result = self.run_installer(arch="s390x")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Unsupported yq CPU architecture", result.stderr)
        self.assertFalse(self.log.exists())
        self.assert_kept_original()

    def test_missing_manifest_is_rejected_before_fetch(self):
        result = self.run_installer(absent_manifest=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Missing yq checksum manifest", result.stderr)
        self.assertFalse(self.log.exists())
        self.assert_kept_original()

    def test_duplicate_checksums_are_rejected(self):
        line = (
            f"{hashlib.sha256(b'fixture yq executable').hexdigest()}  yq_{PINNED_VERSION}_linux_amd64\n"
        )
        self.manifest.write_text(line + line)
        result = self.run_installer()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Duplicate", result.stderr)
        self.assertFalse(self.log.exists())
        self.assert_kept_original()

    def test_short_digest_is_rejected(self):
        self.manifest.write_text(f"abc  yq_{PINNED_VERSION}_linux_amd64\n")
        result = self.run_installer()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Duplicate or malformed", result.stderr)
        self.assertFalse(self.log.exists())
        self.assert_kept_original()

    def test_bad_characters_in_digest_are_rejected(self):
        self.manifest.write_text("z" * 64 + f"  yq_{PINNED_VERSION}_linux_amd64\n")
        result = self.run_installer()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Invalid or absent", result.stderr)
        self.assertFalse(self.log.exists())
        self.assert_kept_original()

    def test_default_download_uses_shared_version_and_manifest(self):
        result = self.run_installer(use_defaults=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(
            f"https://github.com/mikefarah/yq/releases/download/v{PINNED_VERSION}/yq_linux_amd64",
            self.log.read_text(),
        )
        self.assertEqual(self.binary.read_bytes(), b"fixture yq executable")

    def test_release_manifest_pins_all_four_platforms(self):
        entries = [
            line.split()
            for line in CHECKSUMS.read_text().splitlines()
            if line and not line.startswith("#")
        ]
        for platform in ("linux", "darwin"):
            for arch in ("amd64", "arm64"):
                key = f"yq_{PINNED_VERSION}_{platform}_{arch}"
                with self.subTest(key=key):
                    matches = [digest for digest, name in entries if name == key]
                    self.assertEqual(len(matches), 1)
                    self.assertRegex(matches[0], r"^[0-9a-fA-F]{64}$")

        versions = {
            version
            for path in (ROOT / "Dockerfiles").glob("*.Dockerfile")
            for version in re.findall(
                r'^ENV YQ_VERSION="([0-9]+\.[0-9]+\.[0-9]+)"$',
                path.read_text(),
                re.MULTILINE,
            )
        }
        self.assertEqual(versions, {PINNED_VERSION})

    def test_docs_builder_only_fetches_when_config_overrides_requested(self):
        source = DOCS_BUILD.read_text()
        self.assertIn("install-verified-docs-yq.sh", source)
        self.assertIn(
            'if [[ -n "$REPOSITORY_NAME" || -n "$DEFAULT_BRANCH" '
            '|| -n "$SITEMAP_URL" || -n "$MALCOLM_VERSION" ]]; then',
            source,
        )
        self.assertNotIn("/releases/latest/download/", source)
        self.assertNotIn('curl -sSL -o "$YQ"', source)
        self.assertIn("command -v yq", source)


if __name__ == "__main__":
    unittest.main()
