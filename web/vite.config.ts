import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

// The served CSP is `script-src 'self'; style-src 'self'` (design §4.4), so the
// build must never emit inline scripts or styles. The module-preload polyfill is
// injected as inline code, so it is disabled here.
export default defineConfig({
  plugins: [react()],
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    modulePreload: { polyfill: false },
  },
})
