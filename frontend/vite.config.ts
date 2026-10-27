import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';

export default defineConfig(({ mode }) => ({
  base: mode === 'production' ? '/static/spa/' : '/',
  plugins: [react(), tailwindcss()],
  build: {
    outDir: '../static/spa',
    emptyOutDir: true,
  },
  server: {
    port: 5173,
    proxy: {
      '/api': {
        target: process.env.VV_API_PROXY ?? 'http://127.0.0.1:8099',
        changeOrigin: false,
      },
    },
  },
}));
