import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig({
  plugins: [react()],
  build: {
    rollupOptions: {
      output: {
        manualChunks: {
          framework: ['react-dom', 'react-router-dom', '@tanstack/react-query', 'zustand'],
          form: ['@arco-design/web-react/es/Form'],
        },
      },
    },
  },
  server: {
    port: 5173,
    proxy: {
      '/api': { target: 'http://localhost:8080', ws: true },
      '/agent': { target: 'http://localhost:8080' },
    },
  },
});
