import {
  PLATFORMS,
  RELEASES_URL,
  detectPlatform,
  formatBytes,
  formatDate,
  loadLatestRelease,
} from './releases.js';

const CACHE_KEY = 'tunnelboard.release.v1';
const CACHE_TTL_MS = 10 * 60 * 1000;
const LOCALE_KEY = 'tunnelboard.locale';

// The first format listed for a platform is the one most people want; the
// rest are rendered with less weight.
const PRIMARY_FORMATS = { macos: ['dmg'], windows: ['setup'], linux: ['deb', 'rpm'] };

// The strings this script renders come from the page, which the build fills
// from the same catalog as the markup around them.
function readMessages() {
  try {
    return JSON.parse(document.getElementById('messages')?.textContent ?? '{}');
  } catch {
    return {};
  }
}

const messages = readMessages();

function message(key, values = {}) {
  const template = messages[key] ?? key;
  return template.replace(/\{(\w+)\}/g, (match, name) => values[name] ?? match);
}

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

function enableLanguageMenu() {
  const menu = document.querySelector('[data-lang-menu]');
  if (!menu) return;

  for (const link of menu.querySelectorAll('a[data-locale]')) {
    link.addEventListener('click', () => {
      try {
        localStorage.setItem(LOCALE_KEY, link.dataset.locale);
      } catch {
        // Without storage the choice still applies to this visit.
      }
      // Keep the reader in the section they were looking at.
      if (window.location.hash) link.hash = window.location.hash;
    });
  }

  document.addEventListener('click', (event) => {
    if (menu.open && !menu.contains(event.target)) menu.open = false;
  });
  document.addEventListener('keydown', (event) => {
    if (event.key !== 'Escape' || !menu.open) return;
    menu.open = false;
    menu.querySelector('summary')?.focus();
  });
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
        button.textContent = message('copied');
      } catch {
        button.textContent = message('copy_failed');
      }
      window.setTimeout(() => {
        button.textContent = message('copy');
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
    const label = message('file_label', {
      format: message(`format_${download.format}`),
      arch: message(`arch_${platform}_${download.arch}`),
    });
    link.append(element('span', '', label), element('span', 'file__meta', formatBytes(download.size)));
    const row = element('li');
    row.append(link);
    return row;
  });
  list.replaceChildren(...rows);
}

// The static note under the hero buttons states the license; release status
// is put in front of it rather than replacing it.
function setHeroLine(status) {
  const line = document.querySelector('[data-release-line]');
  if (!line) return;
  line.dataset.license ??= line.textContent.trim();
  line.textContent = `${status} ${line.dataset.license}`;
}

function renderRelease(release) {
  const published = formatDate(release.publishedAt, message('date_locale'));

  const line = document.querySelector('[data-release]');
  if (line) {
    const notes = element('a', '', message('release_notes'));
    notes.href = release.url;
    const all = element('a', '', message('release_all_files'));
    all.href = release.url;
    const parts = [element('strong', '', message('release_version', { version: release.version }))];
    if (release.prerelease) parts.push(element('span', 'tag', message('release_prerelease')));
    if (published) parts.push(message('release_published', { date: published }));
    parts.push(notes, all);
    line.replaceChildren(...parts.flatMap((part, index) => (index === 0 ? [part] : [' · ', part])));
  }

  const label = message(release.prerelease ? 'hero_prerelease_label' : 'hero_release_label');
  setHeroLine(`${label}: ${release.version}${published ? ` (${published})` : ''}.`);

  for (const platform of PLATFORMS) renderFiles(platform, release.downloads[platform]);
}

function renderNoRelease() {
  const notice = document.querySelector('[data-no-release]');
  if (notice) notice.hidden = false;

  const line = document.querySelector('[data-release]');
  if (line) {
    const link = element('a', '', 'GitHub Releases');
    link.href = RELEASES_URL;
    const [before, after = ''] = message('pending_line').split('{link}');
    line.replaceChildren(before, link, after);
  }

  setHeroLine(message('hero_pending'));

  // The static rows link to the releases page, which is empty in this state.
  for (const link of document.querySelectorAll('[data-files] a.file')) {
    const row = element('span', 'file file--pending');
    row.append(
      element('span', '', link.firstElementChild?.textContent ?? ''),
      element('span', 'file__meta', message('pending_meta')),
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
enableLanguageMenu();
enableCopyButtons();
markCurrentPlatform();
showRelease();
