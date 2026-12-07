import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// 开发时把 /api 请求代理到本地 node 服务，避免跨域
export default defineConfig({
  plugins: [react()],
  server: {
    host: '127.0.0.1',
    port: 5173,
    proxy: {
      '/api': 'http://127.0.0.1:8787',
    },
  },
  build: {
    outDir: 'dist',
  },
})
