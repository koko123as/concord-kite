import { defineConfig } from 'vite';

// One small bundle served by concordd from run/ui (relative paths: the core also serves the same
// folder as its external-ui under /ui/). Hashed file names: concordd caches them for good and
// sends index.html with Cache-Control: no-cache.
export default defineConfig({
  base: './',
  esbuild: { jsx: 'automatic', jsxImportSource: 'preact' },
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    target: 'es2020',
    assetsInlineLimit: 0,
    modulePreload: false,
    reportCompressedSize: false,
  },
});
