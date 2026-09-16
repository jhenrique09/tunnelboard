// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import { sveltekit } from '@sveltejs/kit/vite';
import { defineConfig } from 'vitest/config';
import { paraglideVitePlugin } from '@inlang/paraglide-js';
import { desktopDevelopmentPolicy } from './desktopDevPolicy.ts';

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
    sveltekit()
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
