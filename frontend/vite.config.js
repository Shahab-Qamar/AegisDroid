import { defineConfig, loadEnv } from 'vite'
import react from '@vitejs/plugin-react'
import { fileURLToPath } from 'node:url'
const projectRoot = fileURLToPath(new URL('..', import.meta.url))

export default defineConfig(({ mode }) => {
  const env = { ...loadEnv(mode, projectRoot, ''), ...process.env }
  return {
  envDir: projectRoot,
  plugins: [react()],
  // Single-bundle SPA: ~735 kB minified / ~210 kB gzip is well within budget for
  // an offline workstation tool, so the 500 kB advisory is raised rather than
  // forcing speculative code-splitting at the release freeze.
  build: {
    chunkSizeWarningLimit: 1000,
  },
  server: {
    port: Number(env.AEGIS_FRONTEND_PORT || 5173),
    proxy: {
      '/api': {
        target: `http://127.0.0.1:${env.AEGIS_BACKEND_PORT || 9005}`,
        changeOrigin: true,
      }
    }
  }
  }
})
