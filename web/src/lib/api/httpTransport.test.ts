// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import { afterEach, describe, expect, it, vi } from 'vitest';

import { HttpTransport } from './httpTransport';
import { ApiError } from './transport';

afterEach(() => vi.unstubAllGlobals());

function respond(status: number, body: string, contentType = 'application/json') {
  return new Response(body, { status, headers: { 'Content-Type': contentType } });
}

describe('HTTP transport responses', () => {
  it('keeps the status of an error response whose body is not JSON', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => respond(502, '<html>Bad gateway</html>', 'text/html')));

    const failure = await new HttpTransport().send('/api/v1/vpns').catch((reason) => reason);

    expect(failure).toBeInstanceOf(ApiError);
    expect((failure as ApiError).status).toBe(502);
    expect((failure as ApiError).body.code).toBe('error.internal');
  });

  it('reports an unreadable success body as a coded error', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => respond(200, 'not json', 'text/plain')));

    const failure = await new HttpTransport().send('/api/v1/vpns').catch((reason) => reason);

    expect(failure).toBeInstanceOf(ApiError);
    expect((failure as ApiError).body.code).toBe('error.internal');
  });
});

describe('HTTP transport CSRF token', () => {
  it('refreshes a token the restarted backend rejects and retries once', async () => {
    const tokens = ['old-token', 'new-token'];
    const sent: Array<string | null> = [];
    vi.stubGlobal('fetch', vi.fn(async (path: string, init: RequestInit) => {
      if (path === '/api/v1/system') return respond(200, JSON.stringify({ csrf_token: tokens.shift() }));
      const token = new Headers(init.headers).get('X-TunnelBoard-CSRF');
      sent.push(token);
      return token === 'new-token'
        ? respond(200, JSON.stringify({ ok: true }))
        : respond(403, JSON.stringify({ code: 'error.invalid_csrf' }));
    }));

    const result = await new HttpTransport().send('/api/v1/routes/apply', { method: 'POST', body: '{}' });

    expect(result).toEqual({ ok: true });
    expect(sent).toEqual(['old-token', 'new-token']);
  });

  it('does not retry a request rejected for another reason', async () => {
    const fetch = vi.fn(async (path: string) => path === '/api/v1/system'
      ? respond(200, JSON.stringify({ csrf_token: 'token' }))
      : respond(403, JSON.stringify({ code: 'error.invalid_origin' })));
    vi.stubGlobal('fetch', fetch);

    await expect(new HttpTransport().send('/api/v1/routes/apply', { method: 'POST', body: '{}' }))
      .rejects.toBeInstanceOf(ApiError);
    expect(fetch).toHaveBeenCalledTimes(2);
  });
});

