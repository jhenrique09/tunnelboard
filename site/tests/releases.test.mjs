import assert from 'node:assert/strict';
import { test } from 'node:test';

import {
  classifyAsset,
  detectPlatform,
  formatBytes,
  formatDate,
  loadLatestRelease,
  selectRelease,
  summarizeRelease,
} from '../public/assets/js/releases.js';

const DOWNLOAD = 'https://github.com/jhenrique09/tunnelboard/releases/download/v1.2.3/';

function asset(name, size = 1024 * 1024 * 180) {
  return { name, size, browser_download_url: `${DOWNLOAD}${name}` };
}

function release(overrides = {}) {
  return {
    tag_name: 'v1.2.3',
    html_url: 'https://github.com/jhenrique09/tunnelboard/releases/tag/v1.2.3',
    published_at: '2027-01-12T10:00:00Z',
    draft: false,
    prerelease: false,
    assets: [],
    ...overrides,
  };
}

test('classifies every artifact the release workflow publishes', () => {
  const expected = {
    'tunnelboard-1.2.3-macos-arm64.dmg': ['macos', 'dmg', 'arm64'],
    'tunnelboard-1.2.3-macos-x86_64.dmg': ['macos', 'dmg', 'x86_64'],
    'tunnelboard-1.2.3-windows-x86_64-setup.exe': ['windows', 'setup', 'x86_64'],
    'tunnelboard-1.2.3-windows-arm64-setup.exe': ['windows', 'setup', 'arm64'],
    'tunnelboard-1.2.3-windows-x86_64.msi': ['windows', 'msi', 'x86_64'],
    'tunnelboard-1.2.3-windows-arm64.zip': ['windows', 'zip', 'arm64'],
    'tunnelboard_1.2.3_amd64.deb': ['linux', 'deb', 'x86_64'],
    'tunnelboard_1.2.3_arm64.deb': ['linux', 'deb', 'arm64'],
    'tunnelboard-1.2.3-1.x86_64.rpm': ['linux', 'rpm', 'x86_64'],
    'tunnelboard-1.2.3-1.aarch64.rpm': ['linux', 'rpm', 'arm64'],
    'tunnelboard-1.2.3-linux-x86_64.tar.gz': ['linux', 'tar', 'x86_64'],
    'tunnelboard-1.2.3-linux-arm64.tar.gz': ['linux', 'tar', 'arm64'],
  };
  for (const [name, [platform, format, arch]] of Object.entries(expected)) {
    assert.deepEqual(classifyAsset(name), { platform, format, arch }, name);
  }
});

test('classifies prerelease package versions', () => {
  assert.equal(classifyAsset('tunnelboard_1.1.0~rc.1_amd64.deb')?.format, 'deb');
  assert.equal(classifyAsset('tunnelboard-1.1.0~rc.1-1.aarch64.rpm')?.arch, 'arm64');
  assert.equal(classifyAsset('tunnelboard-1.1.0-rc.1-macos-arm64.dmg')?.platform, 'macos');
});

test('ignores metadata, checksums, and foreign files', () => {
  for (const name of [
    'tunnelboard-1.2.3-macos-arm64.SHA256SUMS',
    'tunnelboard-1.2.3-linux-x86_64.build-manifest.json',
    'tunnelboard-1.2.3-linux-x86_64.sbom.json',
    'tunnelboard-1.2.3-windows-x86_64.notices.txt',
    'other-1.2.3-macos-arm64.dmg',
    '',
    undefined,
  ]) {
    assert.equal(classifyAsset(name), null, String(name));
  }
});

test('prefers the newest stable release over a newer prerelease', () => {
  const selected = selectRelease([
    release({ tag_name: 'v1.3.0-rc.1', prerelease: true }),
    release({ tag_name: 'v1.2.3' }),
    release({ tag_name: 'v1.2.2' }),
  ]);
  assert.equal(selected.tag_name, 'v1.2.3');
});

test('falls back to a prerelease and never selects a draft', () => {
  const selected = selectRelease([
    release({ tag_name: 'v1.0.0', draft: true }),
    release({ tag_name: 'v1.0.0-rc.2', prerelease: true }),
    release({ tag_name: 'v1.0.0-rc.1', prerelease: true }),
  ]);
  assert.equal(selected.tag_name, 'v1.0.0-rc.2');
  assert.equal(selectRelease([release({ draft: true })]), null);
  assert.equal(selectRelease([]), null);
  assert.equal(selectRelease({ message: 'Not Found' }), null);
});

test('summarizes a release with recommended formats first', () => {
  const summary = summarizeRelease(
    release({
      assets: [
        asset('tunnelboard-1.2.3-windows-x86_64.zip'),
        asset('tunnelboard-1.2.3-windows-arm64-setup.exe'),
        asset('tunnelboard-1.2.3-windows-x86_64.msi'),
        asset('tunnelboard-1.2.3-windows-x86_64-setup.exe'),
        asset('tunnelboard-1.2.3-macos-x86_64.dmg'),
        asset('tunnelboard-1.2.3-macos-arm64.dmg'),
        asset('tunnelboard-1.2.3-macos-arm64.SHA256SUMS', 120),
      ],
    }),
  );
  assert.equal(summary.version, '1.2.3');
  assert.equal(summary.prerelease, false);
  assert.deepEqual(
    summary.downloads.windows.map((entry) => `${entry.format}/${entry.arch}`),
    ['setup/x86_64', 'setup/arm64', 'msi/x86_64', 'zip/x86_64'],
  );
  assert.deepEqual(
    summary.downloads.macos.map((entry) => entry.arch),
    ['arm64', 'x86_64'],
  );
  assert.deepEqual(summary.downloads.linux, []);
});

test('drops assets that are not downloads of this repository', () => {
  const summary = summarizeRelease(
    release({
      html_url: 'https://example.com/elsewhere',
      assets: [
        {
          name: 'tunnelboard-1.2.3-macos-arm64.dmg',
          size: 10,
          browser_download_url: 'https://example.com/tunnelboard-1.2.3-macos-arm64.dmg',
        },
        {
          name: 'tunnelboard-1.2.3-macos-x86_64.dmg',
          size: 10,
          browser_download_url: 'javascript:alert(1)',
        },
      ],
    }),
  );
  assert.deepEqual(summary.downloads.macos, []);
  assert.equal(summary.url, 'https://github.com/jhenrique09/tunnelboard/releases');
});

test('detects desktop platforms and ignores mobile devices', () => {
  assert.equal(detectPlatform({ platform: 'MacIntel', userAgent: 'Mozilla/5.0 (Macintosh)' }), 'macos');
  assert.equal(detectPlatform({ platform: 'Win32', userAgent: 'Mozilla/5.0 (Windows NT 10.0)' }), 'windows');
  assert.equal(detectPlatform({ platform: 'Linux x86_64', userAgent: 'Mozilla/5.0 (X11; Linux)' }), 'linux');
  assert.equal(detectPlatform({ platform: 'Linux armv8l', userAgent: 'Mozilla/5.0 (Linux; Android 16)' }), null);
  assert.equal(detectPlatform({ platform: 'iPhone', userAgent: 'Mozilla/5.0 (iPhone; like Mac OS X)' }), null);
  assert.equal(detectPlatform(), null);
});

test('formats sizes and dates', () => {
  assert.equal(formatBytes(0), '');
  assert.equal(formatBytes(512 * 1024), '512 KB');
  assert.equal(formatBytes(4.26 * 1024 * 1024), '4.3 MB');
  assert.equal(formatBytes(187 * 1024 * 1024), '187 MB');
  assert.equal(formatBytes(1.5 * 1024 * 1024 * 1024), '1.5 GB');
  assert.equal(formatDate('2027-01-12T23:30:00Z'), '12 January 2027');
  assert.equal(formatDate('2027-01-12T23:30:00Z', 'pt-BR'), '12 de janeiro de 2027');
  assert.equal(formatDate('not a date'), '');
});

test('reports a published release', async () => {
  const result = await loadLatestRelease(async () => ({
    ok: true,
    status: 200,
    json: async () => [release({ assets: [asset('tunnelboard-1.2.3-macos-arm64.dmg')] })],
  }));
  assert.equal(result.state, 'release');
  assert.equal(result.release.downloads.macos.length, 1);
});

test('reports no release for an empty list or a missing repository', async () => {
  const empty = await loadLatestRelease(async () => ({ ok: true, status: 200, json: async () => [] }));
  const missing = await loadLatestRelease(async () => ({ ok: false, status: 404 }));
  assert.deepEqual(empty, { state: 'none' });
  assert.deepEqual(missing, { state: 'none' });
});

test('stays undecided when GitHub cannot be asked', async () => {
  const limited = await loadLatestRelease(async () => ({ ok: false, status: 403 }));
  const offline = await loadLatestRelease(async () => {
    throw new TypeError('network');
  });
  const garbled = await loadLatestRelease(async () => ({
    ok: true,
    status: 200,
    json: async () => {
      throw new SyntaxError('bad json');
    },
  }));
  assert.deepEqual(limited, { state: 'unknown' });
  assert.deepEqual(offline, { state: 'unknown' });
  assert.deepEqual(garbled, { state: 'unknown' });
});
