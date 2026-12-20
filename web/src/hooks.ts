// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import type { Reroute } from '@sveltejs/kit/hooks';

export const reroute: Reroute = ({ url }) =>
  url.pathname === '/index.html' ? '/' : undefined;
