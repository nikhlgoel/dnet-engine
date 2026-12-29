// The phone's page (T260, ADR-0016): built into the Android app's own files.
import { svelte } from '@sveltejs/vite-plugin-svelte';
import { fileURLToPath } from 'node:url';
import { defineConfig, type Plugin } from 'vite';

/** As the window's (ADR-0007 R4): nothing is loaded from anywhere but the app, and the page asks for nothing. */
function contentSecurityPolicy(): Plugin {
  const policy = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'";
  return {
    name: 'dnet-csp',
    apply: 'build',
    transformIndexHtml: (html) => html.replace('<!--csp-->', `<meta http-equiv="Content-Security-Policy" content="${policy}" />`),
  };
}

export default defineConfig({
  plugins: [svelte(), contentSecurityPolicy()],
  root: fileURLToPath(new URL('./src/mobile', import.meta.url)),
  base: './',
  publicDir: false,
  optimizeDeps: { entries: ['index.html'] },
  server: { fs: { allow: ['../../../..'] }, port: 5175, strictPort: true },
  build: {
    target: 'es2022',
    sourcemap: false,
    cssCodeSplit: false,
    assetsInlineLimit: 0,
    outDir: fileURLToPath(new URL('../dnet-android/app/src/main/assets/web', import.meta.url)),
    emptyOutDir: true,
  },
});
