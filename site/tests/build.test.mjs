import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

import { LOCALES, assetVersion, build, compareCatalogs, escapeHtml, generate, render, scriptJson } from '../scripts/build.mjs';

test('committed pages match the templates and catalogs', () => {
  assert.deepEqual(build({ check: true }), [], 'run "npm --prefix site run build" and commit the result');
});

test('every locale gets a home page and a not-found page', () => {
  const files = Object.keys(generate()).sort();
  const expected = LOCALES.flatMap((locale) => [`${locale.path}404.html`, `${locale.path}index.html`]);
  assert.deepEqual(files, [...expected, 'sitemap.xml'].sort());
});

test('pages declare their language and every alternate', () => {
  const files = generate();
  for (const locale of LOCALES) {
    const page = files[`${locale.path}index.html`];
    assert.ok(page.includes(`<html lang="${locale.code}">`), locale.code);
    assert.ok(page.includes(`<link rel="canonical" href="https://tunnelboard.app/${locale.path}">`), locale.code);
    for (const other of LOCALES) {
      assert.ok(
        page.includes(`<link rel="alternate" hreflang="${other.code}" href="https://tunnelboard.app/${other.path}">`),
        `${locale.code} -> ${other.code}`,
      );
    }
    assert.ok(page.includes('hreflang="x-default" href="https://tunnelboard.app/"'), locale.code);
    assert.equal(page.match(/aria-current="page"/g)?.length, 1, locale.code);
    assert.ok(!/\{\{|\}\}/.test(page), `${locale.code} has an unrendered placeholder`);
  }
});

test('only the default page redirects by browser language', () => {
  const files = generate();
  assert.ok(files['index.html'].includes('assets/js/locale.js'));
  assert.ok(files['index.html'].includes('data-locales="{&quot;en&quot;:&quot;./&quot;,&quot;pt-BR&quot;:&quot;pt-br/&quot;}"'));
  assert.ok(!files['pt-br/index.html'].includes('locale.js'));
});

test('translated pages reach shared assets and the other locales', () => {
  const page = generate()['pt-br/index.html'];
  assert.ok(page.includes(`href="../assets/css/site.css?v=${assetVersion()}"`));
  assert.ok(page.includes('src="../assets/screenshots/pt-BR/workspace-light.png"'));
  assert.ok(page.includes('<a href="../" hreflang="en" lang="en" data-locale="en">English</a>'));
});

test('pages load their styles and scripts by a content version', () => {
  const version = assetVersion();
  assert.match(version, /^[0-9a-f]{12}$/);
  for (const locale of LOCALES) {
    const page = generate()[`${locale.path}index.html`];
    assert.ok(page.includes(`assets/js/main.js?v=${version}"`), locale.code);
    assert.ok(page.includes(`assets/css/site.css?v=${version}"`), locale.code);
  }
});

test('runtime strings are embedded without the catalog prefix', () => {
  for (const locale of LOCALES) {
    const page = generate()[`${locale.path}index.html`];
    const block = page.match(/<script type="application\/json" id="messages">(.*?)<\/script>/s);
    const messages = JSON.parse(block[1]);
    const catalog = JSON.parse(readFileSync(new URL(`../messages/${locale.code}.json`, import.meta.url), 'utf8'));
    assert.equal(messages.copy, catalog.js_copy);
    assert.ok(Object.keys(messages).every((key) => !key.startsWith('js_')));
    assert.ok(!('hero_title' in messages));
  }
});

test('render escapes text, passes trusted markup, and rejects unknown keys', () => {
  const values = { text: 'a < b & "c"', html: '<code>x</code>', quote: 'say "hi" </script>' };
  assert.equal(render('{{text}}', values), 'a &lt; b &amp; &quot;c&quot;');
  assert.equal(render('{{{html}}}', values), '<code>x</code>');
  assert.equal(render('{{quote|json}}', values), '"say \\"hi\\" \\u003c/script>"');
  assert.throws(() => render('{{missing}}', values), /Unknown template key/);
  assert.throws(() => render('{{text|upper}}', values), /Unknown template filter/);
  assert.equal(escapeHtml('<a href="x">'), '&lt;a href=&quot;x&quot;&gt;');
  assert.equal(scriptJson({ a: '</script>' }), '{"a":"\\u003c/script>"}');
});

test('catalog comparison reports missing, extra, and empty keys', () => {
  const result = compareCatalogs({ a: 'A', b: 'B', c: 'C' }, { a: 'A', c: ' ', d: 'D' });
  assert.deepEqual(result, { missing: ['b'], extra: ['d'], empty: ['c'] });
});

test('catalog placeholders agree across locales', () => {
  const read = (code) => JSON.parse(readFileSync(new URL(`../messages/${code}.json`, import.meta.url), 'utf8'));
  const reference = read(LOCALES[0].code);
  const placeholders = (text) => (text.match(/\{\w+\}/g) ?? []).sort();
  for (const locale of LOCALES.slice(1)) {
    const catalog = read(locale.code);
    for (const [key, text] of Object.entries(reference)) {
      assert.deepEqual(placeholders(catalog[key]), placeholders(text), `${locale.code}: ${key}`);
    }
  }
});
