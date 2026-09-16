// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import type { Plugin } from 'vite';

/** Preserve pywebview API creation if browser tooling rewrites SvelteKit output. */
export function desktopScriptPolicy(policy: string): string {
  const directives = policy.split(';').map((part) => part.trim()).filter(Boolean);
  const index = directives.findIndex((part) => /^script-src(?:\s|$)/.test(part));
  if (index === -1) {
    directives.push("script-src 'self' 'unsafe-eval'");
  } else if (!directives[index].split(/\s+/).includes("'unsafe-eval'")) {
    directives[index] += " 'unsafe-eval'";
  }
  return directives.join('; ');
}

export function desktopDevelopmentPolicy(): Plugin {
  return {
    name: 'tunnelboard-desktop-development-policy',
    apply: 'serve',
    configureServer(server) {
      server.middlewares.use((request, response, next) => {
        if (request.headers.accept?.includes('text/html')) {
          // SvelteKit's 304 response omits CSP. An unchanged HTML body would
          // therefore reuse a cached browser policy even after it was corrected.
          delete request.headers['if-none-match'];
          delete request.headers['if-modified-since'];
          response.setHeader('Cache-Control', 'no-store');
        }
        const setHeader = response.setHeader.bind(response);
        response.setHeader = (name, value) => {
          if (name.toLowerCase() === 'content-security-policy' && typeof value === 'string') {
            // Persisting a document also persists the policy used to create its bridge.
            setHeader('Cache-Control', 'no-store');
            return setHeader(name, desktopScriptPolicy(value));
          }
          return setHeader(name, value);
        };
        next();
      });
    }
  };
}
