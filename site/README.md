# TunnelBoard website

The product page for [tunnelboard.app](https://tunnelboard.app). It is a static
site with no dependencies: everything under `public/` is served as it is, and the
pages in it are committed.

```text
src/                     page templates, one per page, shared by every locale
messages/                one catalog per locale: en.json, pt-BR.json
scripts/build.mjs        renders src + messages into public (Node.js, no packages)
public/
  index.html, 404.html   English pages (generated)
  pt-br/                 Brazilian Portuguese pages (generated)
  sitemap.xml            generated, with the language alternates
  robots.txt
  assets/css/site.css    styles; tokens mirror web/src/styles.css
  assets/js/locale.js    first-visit redirect by browser language
  assets/js/releases.js  release selection and asset classification (pure)
  assets/js/main.js      language menu and download section
  assets/fonts/          DM Sans (SIL OFL 1.1), self-hosted
  assets/img/            icons derived from packaging/icons, social images
  assets/screenshots/    captures of the real SPA per locale, light and dark
tests/                   node --test suites
```

## Build, preview, and test

```bash
npm --prefix site run build     # regenerate public/ after editing src/ or messages/
npm --prefix site run preview   # http://127.0.0.1:4173
npm --prefix site test
```

All three need only Node.js and Python 3; there is nothing to install. The test
suite fails when a committed page no longer matches its template and catalogs, so
run the build and commit its output together with the change that caused it.

Never edit a generated page by hand: the next build overwrites it.

## Rules

- No analytics, cookies, third-party scripts, or remote fonts. The pages'
  Content-Security-Policy allows same-origin assets and one outbound connection, to
  `api.github.com`, used to read the latest release.
- No inline styles or inline scripts; the policy blocks them.
- Screenshots are captures of the real interface rendered from fixture data. Use
  only neutral identifiers in them: `customer-a`, reserved example domains, and
  private address ranges. Never capture a real configuration.
- Keep every claim on the page true of the current `main`. When a provider, a
  platform, a package format, or a security property changes, update the catalogs
  in the same change.
- The page calls a driver a provider. Do not name every third-party component in
  running text, so a new provider needs only a new row in the table.
- Write plainly: say what the application does, without slogans.

## Languages

English is the default language and lives at the site root. Every other locale has
its own directory, so each language is a real page with its own URL, `lang`,
canonical link, and `hreflang` alternates, and it works without JavaScript.

- **Catalogs.** `messages/<locale>.json` holds every visible string, keyed like
  the application's own `web/messages`. Keys starting with `js_` are embedded in
  the page for `main.js`. All catalogs must define exactly the same keys, with the
  same `{placeholders}`; the build and the tests enforce it. Translated text
  belongs in a catalog and nowhere else: templates, keys, code, and comments stay
  in English.
- **Templates.** `{{key}}` inserts escaped text, `{{{key}}}` inserts trusted HTML
  from the catalog (for the few strings that contain a link or `<code>`), and
  `{{key|json}}` inserts a JSON string.
- **Language menu.** A `<details>` element in the header links the pages to each
  other. Choosing a language stores it in `localStorage` under
  `tunnelboard.locale`.
- **Browser language.** `locale.js` is loaded only by the default page. It sends
  a visitor to the page in their language when they have not chosen one and did
  not arrive from another page of the site. It matches the browser's languages in
  order of preference: the exact tag first, then the same primary language, so
  `pt-PT` finds `pt-BR`. A translated URL is never redirected.

To add a locale: add it to `LOCALES` in `scripts/build.mjs`, add
`messages/<code>.json` with every key, add its screenshots under
`public/assets/screenshots/<code>/` and its social image, then run the build.

## Downloads

`releases.js` asks the GitHub Releases API for the repository's releases and offers
the newest stable one, or the newest prerelease when no stable release exists. It
links an asset only when its name matches an artifact produced by
`tunnelboard/desktop_packaging.py` or `tunnelboard/native_packages.py` and its URL
is a release download of this repository. When the artifact names change, update
`ASSET_RULES` and its tests together.

The answer is kept in `localStorage` for 15 minutes and is checked against the current
rules when it is read, so a visitor never sees a format an earlier script stored. Pages
load `site.css` and `main.js` with a `?v=` hash of their content, which the build
writes; rebuild after changing a style or a script.

The section shows one operating system at a time, in tabs, and opens the visitor's own.
`main.js` turns the three panels into tabs; without it the tab list stays hidden and the
panels are stacked under their headings.

The page has three download states: a published release, no release yet, and
GitHub unreachable. The last one keeps the static links to the releases page.

## Screenshots

For each locale, `workspace-*` is the connections workspace with the SPA's own
window controls, `routes-*` is the details panel of a connected connection, and
`diagnostics-*` is the guided check dialog. Each exists as PNG and WebP, in light
and dark, 1280 CSS pixels wide at a device scale factor of 2. To refresh them,
serve the built SPA with a fixture API, select the interface language through the
application's own preference, and capture it in a headless browser; do not start
the real backend, a container, or the desktop shell for this.

## Hosting

GitHub Pages serves `public/` at [tunnelboard.app](https://tunnelboard.app). The
`Site` workflow tests the site and publishes it on every push to `main` that changes
`site/`, and it can be started by hand:

```bash
gh workflow run site.yml --ref main
```

The custom domain is a setting of the repository (**Settings > Pages**), so no `CNAME`
file is needed. DNS is an owner action: the apex needs the four `A` and four `AAAA`
records that
[GitHub documents](https://docs.github.com/en/pages/configuring-a-custom-domain-for-your-github-pages-site/managing-a-custom-domain-for-your-github-pages-site),
and `www` a `CNAME` to `jhenrique09.github.io`, which Pages then redirects to the apex.
Pages serves the root `404.html` for every unknown path, in both languages.
