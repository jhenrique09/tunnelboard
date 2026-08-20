declare global {
  namespace App {}

  interface Window {
    __VPNHUB_DESKTOP__?: import('$lib/api/pywebviewTransport').DesktopBootstrap;
    pywebview?: {
      api: import('$lib/api/pywebviewTransport').DesktopBootstrap['api'];
    };
  }

  interface WindowEventMap {
    pywebviewready: Event;
  }
}

export {};
