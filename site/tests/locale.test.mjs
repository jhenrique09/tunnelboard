import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const SOURCE = readFileSync(new URL('../public/assets/js/locale.js', import.meta.url), 'utf8');
const TARGETS = { en: './', 'pt-BR': 'pt-br/' };

// Runs the real script against a minimal fake of the browser objects it
// touches and returns where it navigated, or null when it stayed.
function visit({ languages, stored = null, referrer = '', search = '', hash = '', storageFails = false, lang = 'en' }) {
  let destination = null;
  const window = {
    location: {
      origin: 'https://tunnelboard.app',
      search,
      hash,
      replace(url) {
        destination = url;
      },
    },
    localStorage: {
      getItem() {
        if (storageFails) throw new Error('denied');
        return stored;
      },
    },
  };
  const context = {
    window,
    URL,
    navigator: { languages, language: languages?.[0] },
    document: {
      referrer,
      documentElement: { lang },
      currentScript: { getAttribute: () => JSON.stringify(TARGETS) },
    },
  };
  vm.runInNewContext(SOURCE, context);
  return destination;
}

test('sends a Portuguese browser to the Portuguese page', () => {
  assert.equal(visit({ languages: ['pt-BR', 'en-US'] }), 'pt-br/');
  assert.equal(visit({ languages: ['pt'] }), 'pt-br/');
  assert.equal(visit({ languages: ['pt-PT', 'en'] }), 'pt-br/');
  assert.equal(visit({ languages: ['PT-br'] }), 'pt-br/');
});

test('leaves English and unsupported languages on the default page', () => {
  assert.equal(visit({ languages: ['en-US', 'pt-BR'] }), null);
  assert.equal(visit({ languages: ['en'] }), null);
  assert.equal(visit({ languages: ['de-DE', 'fr'] }), null);
  assert.equal(visit({ languages: [] }), null);
});

test('uses the first supported language in preference order', () => {
  assert.equal(visit({ languages: ['fr-FR', 'pt-BR', 'en'] }), 'pt-br/');
  assert.equal(visit({ languages: ['fr-FR', 'en-GB', 'pt-BR'] }), null);
});

test('a stored choice overrides the browser language', () => {
  assert.equal(visit({ languages: ['pt-BR'], stored: 'en' }), null);
  assert.equal(visit({ languages: ['en-US'], stored: 'pt-BR' }), 'pt-br/');
  assert.equal(visit({ languages: ['pt-BR'], stored: 'xx' }), 'pt-br/');
});

test('does not redirect a visitor who came from this site', () => {
  assert.equal(visit({ languages: ['pt-BR'], referrer: 'https://tunnelboard.app/pt-br/' }), null);
  assert.equal(visit({ languages: ['pt-BR'], referrer: 'https://example.com/post' }), 'pt-br/');
  assert.equal(
    visit({ languages: ['en'], stored: 'pt-BR', referrer: 'https://tunnelboard.app/pt-br/' }),
    'pt-br/',
  );
});

test('keeps the query string and the section anchor', () => {
  assert.equal(visit({ languages: ['pt-BR'], search: '?ref=x', hash: '#download' }), 'pt-br/?ref=x#download');
});

test('falls back to the browser language when storage is unavailable', () => {
  assert.equal(visit({ languages: ['pt-BR'], storageFails: true }), 'pt-br/');
  assert.equal(visit({ languages: ['en'], storageFails: true }), null);
});
