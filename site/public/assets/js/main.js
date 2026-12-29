import {
  PLATFORMS,
  RELEASES_URL,
  detectPlatform,
  formatBytes,
  formatDate,
  loadLatestRelease,
  readCachedResult,
  writeCachedResult,
} from './releases.js';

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

// Turns the three stacked panels into tabs and opens the visitor's own system.
// The markup works without this: the tab list is hidden until it is usable.
function enablePlatformTabs() {
  const root = document.querySelector('[data-downloads]');
  const list = root?.querySelector('[data-tabs]');
  if (!root || !list) return;
  const tabs = [...list.querySelectorAll('[data-tab]')];
  const panels = new Map(tabs.map((tab) => [tab, root.querySelector(`[data-platform="${tab.dataset.tab}"]`)]));
  if (tabs.length === 0 || [...panels.values()].some((panel) => !panel)) return;

  const select = (selected, { focus = false } = {}) => {
    for (const tab of tabs) {
      const active = tab === selected;
      tab.setAttribute('aria-selected', String(active));
      tab.tabIndex = active ? 0 : -1;
      panels.get(tab).hidden = !active;
    }
    if (focus) selected.focus();
  };

  tabs.forEach((tab, index) => {
    const panel = panels.get(tab);
    panel.setAttribute('role', 'tabpanel');
    panel.setAttribute('aria-labelledby', tab.id);
    tab.addEventListener('click', () => select(tab));
    tab.addEventListener('keydown', (event) => {
      const step = { ArrowRight: 1, ArrowLeft: -1 }[event.key];
      let target = null;
      if (step) target = tabs[(index + step + tabs.length) % tabs.length];
      else if (event.key === 'Home') target = tabs[0];
      else if (event.key === 'End') target = tabs[tabs.length - 1];
      if (!target) return;
      event.preventDefault();
      select(target, { focus: true });
    });
  });

  const current = detectPlatform({
    userAgent: navigator.userAgent,
    platform: navigator.userAgentData?.platform ?? navigator.platform ?? '',
  });
  const currentTab = tabs.find((tab) => tab.dataset.tab === current);
  const tag = currentTab && panels.get(currentTab).querySelector('[data-current-tag]');
  if (tag) tag.hidden = false;

  root.classList.add('has-tabs');
  list.hidden = false;
  select(currentTab ?? tabs[0]);
}

function releaseStorage() {
  try {
    return window.localStorage;
  } catch {
    return null;
  }
}

function renderFiles(platform, downloads) {
  const list = document.querySelector(`[data-platform="${platform}"] [data-files]`);
  // A format this page has no name for is left out, never shown by its key.
  const named = downloads.filter((download) => Object.hasOwn(messages, `format_${download.format}`));
  if (!list || named.length === 0) return;
  const rows = named.map((download) => {
    const primary = PRIMARY_FORMATS[platform].includes(download.format);
    const link = element('a', primary ? 'file' : 'file file--minor');
    link.href = download.url;
    const label = message('file_label', {
      format: message(`format_${download.format}`),
      arch: message(`arch_${platform}_${download.arch}`),
    });
    link.append(element('span', '', label), element('span', 'file__meta', formatBytes(download.size, message('date_locale'))));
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
  const storage = releaseStorage();
  let result = readCachedResult(storage);
  if (!result) {
    result = await loadLatestRelease();
    writeCachedResult(storage, result);
  }
  if (result.state === 'release') renderRelease(result.release);
  else if (result.state === 'none') renderNoRelease();
}

watchHeader();
enableLanguageMenu();
enableCopyButtons();
enablePlatformTabs();
showRelease();
