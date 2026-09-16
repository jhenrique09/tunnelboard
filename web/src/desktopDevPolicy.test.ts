// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import { describe, expect, it } from 'vitest';
import { createServer } from 'node:http';
import type { Connect, ViteDevServer } from 'vite';
import { desktopDevelopmentPolicy, desktopScriptPolicy } from '../desktopDevPolicy';

describe('desktop development script policy', () => {
  it('permits bridge creation after browser sync while retaining all other directives', () => {
    expect(desktopScriptPolicy(
      "default-src 'self'; script-src 'self' 'sha256-example'; object-src 'none'; base-uri 'none'"
    )).toBe(
      "default-src 'self'; script-src 'self' 'sha256-example' 'unsafe-eval'; object-src 'none'; base-uri 'none'"
    );
  });

  it('keeps the desktop permission idempotent', () => {
    const policy = "default-src 'self'; script-src 'self' 'unsafe-eval'";
    expect(desktopScriptPolicy(policy)).toBe(policy);
  });

  it('adds a desktop script directive when only the default policy exists', () => {
    expect(desktopScriptPolicy("default-src 'self'; object-src 'none'")).toBe(
      "default-src 'self'; object-src 'none'; script-src 'self' 'unsafe-eval'"
    );
  });

  it('prevents caching the document together with an obsolete bridge policy', async () => {
    let middleware: Connect.NextHandleFunction;
    const configure = desktopDevelopmentPolicy().configureServer;
    if (typeof configure !== 'function') throw new Error('Missing development middleware');
    configure.call({} as ThisParameterType<typeof configure>, {
      middlewares: { use: (handler: Connect.NextHandleFunction) => { middleware = handler; } }
    } as unknown as ViteDevServer);
    const server = createServer((request, response) => {
      middleware(request, response, () => {
        if (request.headers['if-none-match'] || request.headers['if-modified-since']) {
          response.writeHead(304).end();
          return;
        }
        response.setHeader('content-security-policy', "script-src 'self'");
        response.end('<!doctype html>');
      });
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    try {
      const address = server.address();
      if (!address || typeof address === 'string') throw new Error('Missing test server port');
      const response = await fetch(`http://127.0.0.1:${address.port}/`, {
        headers: {
          Accept: 'text/html',
          'If-None-Match': '"previous-document"',
          'If-Modified-Since': 'Mon, 01 Jan 2024 00:00:00 GMT'
        }
      });
      expect(response.status).toBe(200);
      expect(response.headers.get('cache-control')).toBe('no-store');
      expect(response.headers.get('content-security-policy')).toBe("script-src 'self' 'unsafe-eval'");
      await response.text();
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });
});
