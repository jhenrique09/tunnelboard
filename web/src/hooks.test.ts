// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import { describe, expect, it } from 'vitest';

import { reroute } from './hooks';

describe('desktop entry rerouting', () => {
  it('renders the root route when pywebview serves index.html directly', () => {
    expect(
      reroute({
        url: new URL('http://127.0.0.1:43123/index.html#tunnelboard_transport=pywebview'),
        fetch
      })
    ).toBe('/');
  });

  it('leaves application routes unchanged', () => {
    expect(
      reroute({
        url: new URL('http://127.0.0.1:43123/'),
        fetch
      })
    ).toBeUndefined();
  });
});
