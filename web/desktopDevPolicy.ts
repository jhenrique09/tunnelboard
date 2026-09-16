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
      server.middlewares.use((_request, response, next) => {
        const setHeader = response.setHeader.bind(response);
        response.setHeader = (name, value) => setHeader(
          name,
          name.toLowerCase() === 'content-security-policy' && typeof value === 'string'
            ? desktopScriptPolicy(value)
            : value
        );
        next();
      });
    }
  };
}
