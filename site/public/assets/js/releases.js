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
// never needs an edit here. The Windows MSI of version 1.0.0 is left out on
// purpose: Setup installs the same package.
const ASSET_RULES = [
  { platform: 'macos', format: 'dmg', arch: 'arm64', pattern: /-macos-arm64\.dmg$/ },
  { platform: 'macos', format: 'dmg', arch: 'x86_64', pattern: /-macos-x86_64\.dmg$/ },
  { platform: 'windows', format: 'setup', arch: 'x86_64', pattern: /-windows-x86_64-setup\.exe$/ },
  { platform: 'windows', format: 'setup', arch: 'arm64', pattern: /-windows-arm64-setup\.exe$/ },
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

export function classifyAsset(name) {
  if (typeof name !== 'string' || !name.startsWith('tunnelboard')) return null;
  const rule = ASSET_RULES.find((candidate) => candidate.pattern.test(name));
  if (!rule) return null;
  return { platform: rule.platform, format: rule.format, arch: rule.arch };
}

export function formatBytes(bytes, locale = 'en-GB') {
  if (!Number.isFinite(bytes) || bytes <= 0) return '';
  const number = (value, digits) =>
    new Intl.NumberFormat(locale, { minimumFractionDigits: digits, maximumFractionDigits: digits, useGrouping: false }).format(value);
  const megabytes = bytes / (1024 * 1024);
  if (megabytes >= 1024) return `${number(megabytes / 1024, 1)} GB`;
  if (megabytes >= 10) return `${number(megabytes, 0)} MB`;
  if (megabytes >= 1) return `${number(megabytes, 1)} MB`;
  return `${number(Math.max(1, Math.round(bytes / 1024)), 0)} KB`;
}

export function formatDate(iso, locale = 'en-GB') {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return '';
  return new Intl.DateTimeFormat(locale, {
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

// Semantic version order of two tags such as "v1.2.10" and "v1.3.0-rc.1".
// A tag that is not a version sorts below every version.
export function compareVersions(first, second) {
  const parse = (tag) => {
    const match = /^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?/.exec(String(tag));
    if (!match) return null;
    return { core: match.slice(1, 4).map(Number), pre: match[4] ? match[4].split('.') : [] };
  };
  const left = parse(first);
  const right = parse(second);
  if (!left || !right) return (left ? 1 : 0) - (right ? 1 : 0);
  for (let index = 0; index < 3; index += 1) {
    if (left.core[index] !== right.core[index]) return left.core[index] - right.core[index];
  }
  // A release without prerelease identifiers is newer than one with them.
  if (!left.pre.length || !right.pre.length) return right.pre.length - left.pre.length;
  for (let index = 0; index < Math.max(left.pre.length, right.pre.length); index += 1) {
    const a = left.pre[index];
    const b = right.pre[index];
    if (a === undefined || b === undefined) return a === undefined ? -1 : 1;
    if (a === b) continue;
    const numericA = /^\d+$/.test(a);
    const numericB = /^\d+$/.test(b);
    if (numericA && numericB) return Number(a) - Number(b);
    if (numericA !== numericB) return numericA ? -1 : 1;
    return a < b ? -1 : 1;
  }
  return 0;
}

function publishedTime(release) {
  const time = Date.parse(release.published_at ?? '');
  return Number.isNaN(time) ? -Infinity : time;
}

// Newest first: by publication date, then by version. The API's own order is
// by creation date, which a re-published or back-filled release breaks.
function newestFirst(first, second) {
  const byDate = publishedTime(second) - publishedTime(first);
  if (byDate !== 0 && !Number.isNaN(byDate)) return byDate;
  return compareVersions(second.tag_name, first.tag_name);
}

// Picks the release to offer: the newest published stable release, or the
// newest published prerelease when no stable release exists yet.
export function selectRelease(releases) {
  if (!Array.isArray(releases)) return null;
  const published = releases
    .filter((release) => release && release.draft !== true && typeof release.tag_name === 'string')
    .sort(newestFirst);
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
  // Whole words only: "darwin" contains "win" but is macOS.
  if (/\b(?:mac|macos|macintel|macintosh|darwin)\b/.test(haystack)) return 'macos';
  if (/\b(?:windows|win32|win64)\b/.test(haystack)) return 'windows';
  if (/\b(?:linux|x11|cros)\b/.test(haystack)) return 'linux';
  return null;
}

// The answer is shared by every tab through localStorage, so reading the page
// in several tabs does not spend GitHub's anonymous rate limit once per tab.
export const CACHE_KEY = 'tunnelboard.release.v2';
export const CACHE_TTL_MS = 15 * 60 * 1000;

function isCacheableResult(result) {
  if (!result || typeof result !== 'object') return false;
  if (result.state === 'none') return true;
  return result.state === 'release' && typeof result.release?.version === 'string'
    && typeof result.release?.downloads === 'object';
}

// A stored answer may have been written by an earlier version of this script,
// so its downloads are checked against the current rules before they are used.
function withCurrentDownloads(result) {
  if (result.state !== 'release') return result;
  const downloads = {};
  for (const platform of PLATFORMS) {
    const entries = Array.isArray(result.release.downloads[platform]) ? result.release.downloads[platform] : [];
    downloads[platform] = entries.filter((entry) => {
      const kind = classifyAsset(entry?.name);
      return kind?.platform === platform && kind.format === entry.format && kind.arch === entry.arch
        && isReleaseDownloadUrl(entry.url);
    });
  }
  return { ...result, release: { ...result.release, downloads } };
}

export function readCachedResult(storage, now = Date.now()) {
  try {
    const cached = JSON.parse(storage?.getItem(CACHE_KEY) ?? 'null');
    if (
      cached && Number.isFinite(cached.at) && now >= cached.at && now - cached.at < CACHE_TTL_MS
      && isCacheableResult(cached.result)
    ) {
      return withCurrentDownloads(cached.result);
    }
  } catch {
    // Storage can be unavailable or damaged; a fresh request is always correct.
  }
  return null;
}

export function writeCachedResult(storage, result, now = Date.now()) {
  // An undecided answer is retried on the next visit rather than remembered.
  if (!isCacheableResult(result)) return;
  try {
    storage?.setItem(CACHE_KEY, JSON.stringify({ at: now, result }));
  } catch {
    // Nothing to do without storage.
  }
}

// Resolves to one of:
//   { state: 'release', release }  a published release exists
//   { state: 'none' }              the repository has no published release
//   { state: 'unknown' }           GitHub could not be asked or did not find the
//                                  repository; keep the static links
export async function loadLatestRelease(fetchImplementation = globalThis.fetch) {
  let response;
  try {
    response = await fetchImplementation(RELEASES_API_URL, {
      headers: { Accept: 'application/vnd.github+json' },
    });
  } catch {
    return { state: 'unknown' };
  }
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
