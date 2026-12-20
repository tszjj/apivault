import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'

// 前端构建产物输出到 internal/web/dist，由 internal/web/embed.go 内嵌进 Go 二进制。
export default defineConfig({
  base: '/',
  plugins: [vue()],
  build: {
    outDir: '../internal/web/dist',
    emptyOutDir: true,
    assetsDir: 'assets',
    sourcemap: false,
    target: 'es2020',
  },
  server: {
    port: 5173,
    // 仅用于本地开发调试：代理到本机 Go 服务。
    // changeOrigin 保持 false，使后端 Origin 校验（Origin host == Host）可以通过。
    proxy: {
      '/api': { target: 'http://127.0.0.1:8080', changeOrigin: false },
    },
  },
})
