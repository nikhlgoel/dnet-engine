import { svelte } from '@sveltejs/vite-plugin-svelte';
import { defineConfig, type Plugin } from 'vite';

/**
 * T249 (ADR-0015) — the setup window's page, built on its own into `dist-setup` for apps/dnet-setup.
 *
 * The Content-Security-Policy is the app window's (vite.config.ts); a test holds the two to be the same.
 */
function contentSecurityPolicy(): Plugin {
  const policy = [
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self'",
    "img-src 'self' data:",
    "connect-src 'self' ipc: http://ipc.localhost",
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'none'",
  ].join('; ');
  return {
    name: 'dnet-csp',
    apply: 'build',
    transformIndexHtml: (html) =>
      html.replace('<!--csp-->', `<meta http-equiv="Content-Security-Policy" content="${policy}" />`),
  };
}

export default defineConfig({
  plugins: [svelte(), contentSecurityPolicy()],
  // As in vite.config.ts: without this the development server searches the Rust build folder for pages.
  optimizeDeps: { entries: ['setup.html'] },
  server: { fs: { allow: ['../..'] }, port: 5174, strictPort: true, watch: { ignored: ['**/src-tauri/**'] } },
  preview: { port: 5175, strictPort: true },
  build: {
    target: 'es2022',
    sourcemap: false,
    cssCodeSplit: false,
    assetsInlineLimit: 0,
    outDir: 'dist-setup',
    emptyOutDir: true,
    rollupOptions: { input: 'setup.html' },
  },
});
