// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import adapter from '@sveltejs/adapter-static';
import { sveltekit } from '@sveltejs/kit/vite';
import { defineConfig } from 'vitest/config';
import { paraglideVitePlugin } from '@inlang/paraglide-js';
import { desktopDevelopmentPolicy } from './desktopDevPolicy.ts';

const desktopFrontend = process.env.TUNNELBOARD_FRONTEND_MODE === 'desktop';

export default defineConfig(({ mode }) => ({
  plugins: [
    ...(mode === 'desktop' ? [desktopDevelopmentPolicy()] : []),
    paraglideVitePlugin({
      project: './project.inlang',
      outdir: './src/lib/paraglide',
      strategy: ['globalVariable', 'localStorage', 'preferredLanguage', 'baseLocale'],
      localStorageKey: 'TUNNELBOARD_LOCALE',
      emitTsDeclarations: true
    }),
    sveltekit({
      paths: {
        relative: true
      },
      adapter: adapter({ fallback: 'index.html' }),
      // SvelteKit 3 polls for a new deployment every hour by default. The SPA is
      // served from the local build, so keep the SvelteKit 2 behaviour of no polling.
      version: {
        pollInterval: 0
      },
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
    })
  ],
  server: {
    host: '127.0.0.1',
    port: 5173,
    proxy: mode === 'desktop' ? undefined : {
      '/api': {
        target: 'http://127.0.0.1:8844',
        ws: true
      }
    }
  },
  test: {
    include: ['src/**/*.test.ts']
  }
}));
