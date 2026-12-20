# TunnelBoard website

The product page for [tunnelboard.app](https://tunnelboard.app). It is a static
site with no build step and no dependencies: everything under `public/` is served
as it is.

```text
public/
  index.html             the page
  404.html               not-found page, uses root-relative asset paths
  robots.txt, sitemap.xml
  assets/css/site.css    styles; tokens mirror web/src/styles.css
  assets/js/releases.js  release selection and asset classification (pure)
  assets/js/main.js      DOM wiring for the download section
  assets/fonts/          DM Sans (SIL OFL 1.1), self-hosted
  assets/img/            icons derived from packaging/icons, social image
  assets/screenshots/    captures of the real SPA, light and dark
tests/                   node --test suite for releases.js
```

## Preview and test

```bash
npm --prefix site run preview   # http://127.0.0.1:4173
npm --prefix site test
```

Both need only Node.js and Python 3; there is nothing to install.

## Rules

- No analytics, cookies, third-party scripts, or remote fonts. The page's
  Content-Security-Policy allows same-origin assets and one outbound connection, to
  `api.github.com`, used to read the latest release.
- No inline styles or inline scripts; the policy blocks them.
- Screenshots are captures of the real interface rendered from fixture data. Use
  only neutral identifiers in them: `customer-a`, reserved example domains, and
  private address ranges. Never capture a real configuration.
- Keep every claim on the page true of the current `main`. When a driver, a
  platform, a package format, or a security property changes, update the page in
  the same change.

## Downloads

`releases.js` asks the GitHub Releases API for the repository's releases and offers
the newest stable one, or the newest prerelease when no stable release exists. It
links an asset only when its name matches an artifact produced by
`tunnelboard/desktop_packaging.py` or `tunnelboard/native_packages.py` and its URL
is a release download of this repository. When the artifact names change, update
`ASSET_RULES` and its tests together.

The page has three download states: a published release, no release yet, and
GitHub unreachable. The last one keeps the static links to the releases page.

## Screenshots

`workspace-*` is the connections workspace with the SPA's own window controls,
`routes-*` is the details panel of a connected connection, and `diagnostics-*` is
the guided check dialog. Each exists as PNG and WebP, in light and dark. They are
1280 CSS pixels wide at a device scale factor of 2. To refresh them, serve the
built SPA with a fixture API and capture it in a headless browser; do not start the
real backend, a container, or the desktop shell for this.

## Hosting

Any static host works: publish `public/` at the root of `tunnelboard.app` and serve
`404.html` for unknown paths. Hosting, DNS, and the `www` redirect are owner
actions and are not configured by this repository.
