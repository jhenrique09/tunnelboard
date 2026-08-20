import adapter from '@sveltejs/adapter-static';

/** @type {import('@sveltejs/kit').Config} */
const config = {
  kit: {
    paths: {
      relative: true
    },
    adapter: adapter({ fallback: 'index.html' }),
    csp: {
      mode: 'hash',
      directives: {
        'default-src': ['self'],
        'script-src': ['self'],
        // xterm's DOM renderer calculates cell, cursor, and selection geometry at
        // runtime. It writes only library-owned CSS; scripts remain restricted to
        // the versioned application bundle.
        'style-src': ['self', 'unsafe-inline'],
        'connect-src': ['self', 'ws://127.0.0.1:*', 'ws://localhost:*'],
        'img-src': ['self', 'data:'],
        'font-src': ['self'],
        'base-uri': ['none'],
        'object-src': ['none'],
        'form-action': ['self']
      }
    }
  }
};

export default config;
