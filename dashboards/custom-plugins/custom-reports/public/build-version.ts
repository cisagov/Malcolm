// Build timestamp injected at Docker build time.
// Contains a Unix epoch second string; falls back to "unknown" if the file isn't present.
// webpack's content hash picks this up, so the bundle filename changes on every build.
const fs = require('fs');
const path = require('path');

const tsPath = path.resolve(__dirname, 'build-timestamp.txt');
let _BUILD_VERSION = 'unknown';

try {
  if (fs.existsSync(tsPath)) {
    _BUILD_VERSION = fs.readFileSync(tsPath, 'utf8').trim();
  }
} catch {
  // ignore — file may not exist (local dev) or fs not available (browser)
}

export const BUILD_VERSION = _BUILD_VERSION;
