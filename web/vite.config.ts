import { sveltekit } from '@sveltejs/kit/vite';
import { defineConfig } from 'vitest/config';
import { paraglideVitePlugin } from '@inlang/paraglide-js';

export default defineConfig(({ mode }) => ({
  plugins: [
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
