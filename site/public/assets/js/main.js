import {
  PLATFORMS,
  RELEASES_URL,
  archLabel,
  detectPlatform,
  formatBytes,
  formatDate,
  formatLabel,
  loadLatestRelease,
} from './releases.js';

const CACHE_KEY = 'tunnelboard.release.v1';
const CACHE_TTL_MS = 10 * 60 * 1000;

// The first format listed for a platform is the one most people want; the
// rest are rendered with less weight.
const PRIMARY_FORMATS = { macos: ['dmg'], windows: ['setup'], linux: ['deb', 'rpm'] };

function element(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function watchHeader() {
  const header = document.querySelector('[data-header]');
  if (!header) return;
  const update = () => header.classList.toggle('is-scrolled', window.scrollY > 8);
  update();
  window.addEventListener('scroll', update, { passive: true });
}

function enableCopyButtons() {
  if (!navigator.clipboard) return;
  for (const button of document.querySelectorAll('[data-copy]')) {
    const code = button.parentElement?.querySelector('code');
    if (!code) continue;
    button.hidden = false;
    button.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(code.textContent ?? '');
        button.textContent = 'Copied';
      } catch {
        button.textContent = 'Not copied';
      }
      window.setTimeout(() => {
        button.textContent = 'Copy';
      }, 1600);
    });
  }
}

function markCurrentPlatform() {
  const current = detectPlatform({
    userAgent: navigator.userAgent,
    platform: navigator.userAgentData?.platform ?? navigator.platform ?? '',
  });
  if (!current) return;
  const card = document.querySelector(`[data-platform="${current}"]`);
  if (!card) return;
  card.classList.add('is-current');
  const tag = card.querySelector('[data-current-tag]');
  if (tag) tag.hidden = false;
}

function readCache() {
  try {
    const cached = JSON.parse(sessionStorage.getItem(CACHE_KEY) ?? 'null');
    if (cached && Date.now() - cached.at < CACHE_TTL_MS) return cached.result;
  } catch {
    // Storage can be unavailable; a fresh request is always correct.
  }
  return null;
}

function writeCache(result) {
  if (result.state === 'unknown') return;
  try {
    sessionStorage.setItem(CACHE_KEY, JSON.stringify({ at: Date.now(), result }));
  } catch {
    // Nothing to do without storage.
  }
}

function renderFiles(platform, downloads) {
  const list = document.querySelector(`[data-platform="${platform}"] [data-files]`);
  if (!list || downloads.length === 0) return;
  const rows = downloads.map((download) => {
    const primary = PRIMARY_FORMATS[platform].includes(download.format);
    const link = element('a', primary ? 'file' : 'file file--minor');
    link.href = download.url;
    link.append(
      element('span', '', `${formatLabel(download.format)}, ${archLabel(platform, download.arch)}`),
      element('span', 'file__meta', formatBytes(download.size)),
    );
    const row = element('li');
    row.append(link);
    return row;
  });
  list.replaceChildren(...rows);
}

function renderRelease(release) {
  const published = formatDate(release.publishedAt);

  const line = document.querySelector('[data-release]');
  if (line) {
    const notes = element('a', '', 'Release notes');
    notes.href = release.url;
    const all = element('a', '', 'all files and checksums');
    all.href = release.url;
    line.replaceChildren(element('strong', '', `Version ${release.version}`));
    if (release.prerelease) line.append(element('span', 'tag', 'Pre-release'));
    line.append(published ? `, published ${published}. ` : '. ', notes, ' and ', all, '.');
  }

  const heroLine = document.querySelector('[data-release-line]');
  if (heroLine) {
    const label = release.prerelease ? 'Latest pre-release' : 'Latest release';
    heroLine.textContent = `${label}: ${release.version}${published ? `, ${published}` : ''}. Free software under GPL-3.0-or-later.`;
  }

  for (const platform of PLATFORMS) renderFiles(platform, release.downloads[platform]);
}

function renderNoRelease() {
  const notice = document.querySelector('[data-no-release]');
  if (notice) notice.hidden = false;

  const line = document.querySelector('[data-release]');
  if (line) {
    const link = element('a', '', 'GitHub Releases');
    link.href = RELEASES_URL;
    line.replaceChildren('Installers will be published on ', link, ' for the platforms below.');
  }

  const heroLine = document.querySelector('[data-release-line]');
  if (heroLine) {
    heroLine.textContent = 'Pre-1.0: no release published yet, build it from source. Free software under GPL-3.0-or-later.';
  }

  // The static rows link to the releases page, which is empty in this state.
  for (const link of document.querySelectorAll('[data-files] a.file')) {
    const row = element('span', 'file file--pending');
    row.append(
      element('span', '', link.firstElementChild?.textContent ?? ''),
      element('span', 'file__meta', 'With the first release'),
    );
    link.replaceWith(row);
  }
}

async function showRelease() {
  let result = readCache();
  if (!result) {
    result = await loadLatestRelease();
    writeCache(result);
  }
  if (result.state === 'release') renderRelease(result.release);
  else if (result.state === 'none') renderNoRelease();
}

watchHeader();
enableCopyButtons();
markCurrentPlatform();
showRelease();
