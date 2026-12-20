// Release lookup for the download section.
//
// Everything in this module is a pure function so it can be tested with
// `node --test` and no browser. The DOM wiring lives in main.js.

export const REPOSITORY = 'jhenrique09/tunnelboard';
export const REPOSITORY_URL = `https://github.com/${REPOSITORY}`;
export const RELEASES_URL = `${REPOSITORY_URL}/releases`;
export const RELEASES_API_URL = `https://api.github.com/repos/${REPOSITORY}/releases?per_page=10`;

const DOWNLOAD_PREFIX = `${REPOSITORY_URL}/releases/download/`;

// Ordered: the first matching format of a platform is the one to recommend.
// Patterns follow the names produced by tunnelboard/desktop_packaging.py and
// tunnelboard/native_packages.py; they match on suffix so a version change
// never needs an edit here.
const ASSET_RULES = [
  { platform: 'macos', format: 'dmg', arch: 'arm64', pattern: /-macos-arm64\.dmg$/ },
  { platform: 'macos', format: 'dmg', arch: 'x86_64', pattern: /-macos-x86_64\.dmg$/ },
  { platform: 'windows', format: 'setup', arch: 'x86_64', pattern: /-windows-x86_64-setup\.exe$/ },
  { platform: 'windows', format: 'setup', arch: 'arm64', pattern: /-windows-arm64-setup\.exe$/ },
  { platform: 'windows', format: 'msi', arch: 'x86_64', pattern: /-windows-x86_64\.msi$/ },
  { platform: 'windows', format: 'msi', arch: 'arm64', pattern: /-windows-arm64\.msi$/ },
  { platform: 'windows', format: 'zip', arch: 'x86_64', pattern: /-windows-x86_64\.zip$/ },
  { platform: 'windows', format: 'zip', arch: 'arm64', pattern: /-windows-arm64\.zip$/ },
  { platform: 'linux', format: 'deb', arch: 'x86_64', pattern: /_amd64\.deb$/ },
  { platform: 'linux', format: 'deb', arch: 'arm64', pattern: /_arm64\.deb$/ },
  { platform: 'linux', format: 'rpm', arch: 'x86_64', pattern: /\.x86_64\.rpm$/ },
  { platform: 'linux', format: 'rpm', arch: 'arm64', pattern: /\.aarch64\.rpm$/ },
  { platform: 'linux', format: 'tar', arch: 'x86_64', pattern: /-linux-x86_64\.tar\.gz$/ },
  { platform: 'linux', format: 'tar', arch: 'arm64', pattern: /-linux-arm64\.tar\.gz$/ },
];

export const PLATFORMS = ['macos', 'windows', 'linux'];

const FORMAT_LABELS = {
  dmg: 'Disk image',
  setup: 'Installer',
  msi: 'MSI',
  zip: 'Portable ZIP',
  deb: 'Ubuntu DEB',
  rpm: 'Fedora RPM',
  tar: 'Portable TAR.GZ',
};

const ARCH_LABELS = {
  macos: { arm64: 'Apple silicon', x86_64: 'Intel' },
  windows: { arm64: 'ARM64', x86_64: 'x64' },
  linux: { arm64: 'ARM64', x86_64: 'x86-64' },
};

export function classifyAsset(name) {
  if (typeof name !== 'string' || !name.startsWith('tunnelboard')) return null;
  const rule = ASSET_RULES.find((candidate) => candidate.pattern.test(name));
  if (!rule) return null;
  return { platform: rule.platform, format: rule.format, arch: rule.arch };
}

export function formatLabel(format) {
  return FORMAT_LABELS[format] ?? format;
}

export function archLabel(platform, arch) {
  return ARCH_LABELS[platform]?.[arch] ?? arch;
}

export function formatBytes(bytes) {
  if (!Number.isFinite(bytes) || bytes <= 0) return '';
  const megabytes = bytes / (1024 * 1024);
  if (megabytes >= 1024) return `${(megabytes / 1024).toFixed(1)} GB`;
  if (megabytes >= 10) return `${Math.round(megabytes)} MB`;
  if (megabytes >= 1) return `${megabytes.toFixed(1)} MB`;
  return `${Math.max(1, Math.round(bytes / 1024))} KB`;
}

export function formatDate(iso) {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return '';
  return new Intl.DateTimeFormat('en-GB', {
    day: 'numeric',
    month: 'long',
    year: 'numeric',
    timeZone: 'UTC',
  }).format(date);
}

function isReleaseDownloadUrl(url) {
  return typeof url === 'string' && url.startsWith(DOWNLOAD_PREFIX);
}

function ruleOrder(entry) {
  return ASSET_RULES.findIndex(
    (rule) =>
      rule.platform === entry.platform && rule.format === entry.format && rule.arch === entry.arch,
  );
}

// Picks the release to offer: the newest published stable release, or the
// newest published prerelease when no stable release exists yet. The API
// returns releases newest first.
export function selectRelease(releases) {
  if (!Array.isArray(releases)) return null;
  const published = releases.filter(
    (release) => release && release.draft !== true && typeof release.tag_name === 'string',
  );
  return published.find((release) => release.prerelease !== true) ?? published[0] ?? null;
}

// Reduces a GitHub release object to what the page renders. Assets whose
// name is unknown, or whose URL is not a download of this repository, are
// dropped rather than linked.
export function summarizeRelease(release) {
  if (!release || typeof release.tag_name !== 'string') return null;
  const downloads = { macos: [], windows: [], linux: [] };
  for (const asset of Array.isArray(release.assets) ? release.assets : []) {
    const kind = classifyAsset(asset?.name);
    if (!kind || !isReleaseDownloadUrl(asset.browser_download_url)) continue;
    downloads[kind.platform].push({
      ...kind,
      name: asset.name,
      url: asset.browser_download_url,
      size: Number.isFinite(asset.size) ? asset.size : 0,
    });
  }
  for (const platform of PLATFORMS) {
    downloads[platform].sort((first, second) => ruleOrder(first) - ruleOrder(second));
  }
  const pageUrl =
    typeof release.html_url === 'string' && release.html_url.startsWith(`${RELEASES_URL}/`)
      ? release.html_url
      : RELEASES_URL;
  return {
    version: release.tag_name.replace(/^v/, ''),
    tag: release.tag_name,
    url: pageUrl,
    publishedAt: typeof release.published_at === 'string' ? release.published_at : '',
    prerelease: release.prerelease === true,
    downloads,
  };
}

export function detectPlatform({ userAgent = '', platform = '' } = {}) {
  const haystack = `${platform} ${userAgent}`.toLowerCase();
  if (/android|iphone|ipad|ipod/.test(haystack)) return null;
  if (haystack.includes('win')) return 'windows';
  if (haystack.includes('mac')) return 'macos';
  if (/linux|x11|cros/.test(haystack)) return 'linux';
  return null;
}

// Resolves to one of:
//   { state: 'release', release }  a published release exists
//   { state: 'none' }              the repository has no published release
//   { state: 'unknown' }           GitHub could not be asked; keep static links
export async function loadLatestRelease(fetchImplementation = globalThis.fetch) {
  let response;
  try {
    response = await fetchImplementation(RELEASES_API_URL, {
      headers: { Accept: 'application/vnd.github+json' },
    });
  } catch {
    return { state: 'unknown' };
  }
  if (response.status === 404) return { state: 'none' };
  if (!response.ok) return { state: 'unknown' };
  let payload;
  try {
    payload = await response.json();
  } catch {
    return { state: 'unknown' };
  }
  const release = summarizeRelease(selectRelease(payload));
  return release ? { state: 'release', release } : { state: 'none' };
}
