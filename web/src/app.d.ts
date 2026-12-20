// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

declare global {
  namespace App {}

  interface Window {
    __TUNNELBOARD_DESKTOP__?: import('#lib/api/pywebviewTransport.ts').DesktopBootstrap;
    __TUNNELBOARD_WINDOW_PLATFORM__?: import('#lib/api/types.ts').DesktopWindowPlatform;
    pywebview?: {
      api: import('#lib/api/pywebviewTransport.ts').DesktopBootstrap['api'];
    };
  }

  interface WindowEventMap {
    pywebviewready: Event;
  }
}

export {};
