import { fileURLToPath, URL } from 'node:url'
import { defineConfig } from 'vitest/config'
import vue from '@vitejs/plugin-vue'
import tailwindcss from '@tailwindcss/vite'

// The build goes straight into the Go package that embeds it (internal/ui,
// build tag embedui); vpngw serves it at /ui/.
// npm run dev proxies the API and the sign-in pages to a running vpngw:
// VPNGW_BACKEND=https://vpn-test.example:8443 npm run dev
const backend = process.env.VPNGW_BACKEND ?? 'https://127.0.0.1:8443'
const toBackend = { target: backend, changeOrigin: true, secure: false }

export default defineConfig({
  base: '/ui/',
  plugins: [vue(), tailwindcss()],
  resolve: { alias: { '@': fileURLToPath(new URL('./src', import.meta.url)) } },
  build: {
    outDir: '../internal/ui/dist',
    emptyOutDir: true,
    // Licenses of the bundled frontend dependencies, served at /ui/.vite/license.md.
    license: true,
  },
  server: {
    proxy: { '/api': toBackend, '/login': toBackend, '/logout': toBackend, '/oidc': toBackend, '/admin': toBackend, '/static': toBackend },
  },
  test: {
    environment: 'jsdom',
    include: ['src/**/*.test.ts'],
  },
})
