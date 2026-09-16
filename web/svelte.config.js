// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import adapter from '@sveltejs/adapter-static';

const desktopFrontend = process.env.TUNNELBOARD_FRONTEND_MODE === 'desktop';

/** @type {import('@sveltejs/kit').Config} */
const config = {
  kit: {
    paths: {
      relative: true
    },
    adapter: adapter({ fallback: 'index.html' }),
    csp: {
      mode: 'hash',
      directives: {
        'default-src': ['self'],
        // pywebview 6.2 creates the declared Python API with `new Function`.
        // Limit that permission to the desktop frontend; the browser build keeps
        // the stricter hash-only script policy.
        'script-src': desktopFrontend ? ['self', 'unsafe-eval'] : ['self'],
        // xterm's DOM renderer calculates cell, cursor, and selection geometry at
        // runtime. It writes only library-owned CSS; scripts remain restricted to
        // the versioned application bundle.
        'style-src': ['self', 'unsafe-inline'],
        'connect-src': ['self', 'ws://127.0.0.1:*', 'ws://localhost:*'],
        'img-src': ['self', 'data:'],
        'font-src': ['self'],
        'base-uri': ['none'],
        'object-src': ['none'],
        'form-action': ['self']
      }
    }
  }
};

export default config;
