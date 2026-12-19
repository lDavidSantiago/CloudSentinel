import path from 'node:path'
import tailwindcss from '@tailwindcss/vite'
import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

export default defineConfig({
  plugins: [react(), tailwindcss()],
  resolve: { alias: { '@': path.resolve(import.meta.dirname, './src') } },
  server: {
    // Dev only: /api/agent -> local agent (cd agent; python main.py). Same origin, so no CORS.
    proxy: {
      '/api/agent': {
        target: process.env.AGENT_DEV_URL ?? 'http://localhost:8080',
        rewrite: () => '/invocations',
      },
    },
  },
})
