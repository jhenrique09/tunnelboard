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
