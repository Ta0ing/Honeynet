import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig({
  plugins: [react()],
  build: {
    rollupOptions: {
      output: {
        manualChunks(id) {
          const normalized = id.replace(/\\/g, '/');
          if (
            normalized.includes('/node_modules/react/')
            || normalized.includes('/node_modules/react-dom/')
            || normalized.includes('/node_modules/react-router/')
            || normalized.includes('/node_modules/react-router-dom/')
            || normalized.includes('/node_modules/scheduler/')
            || normalized.includes('/node_modules/@tanstack/react-query/')
            || normalized.includes('/node_modules/@tanstack/query-core/')
            || normalized.includes('/node_modules/zustand/')
          ) {
            return 'framework';
          }
          if (
            normalized.includes('/node_modules/@arco-design/web-react/es/Button/')
            || normalized.includes('/node_modules/@arco-design/web-react/es/Tag/')
            || normalized.includes('/node_modules/@arco-design/web-react/es/Space/')
            || normalized.includes('/node_modules/@arco-design/web-react/es/Tooltip/')
            || normalized.includes('/node_modules/@arco-design/web-react/es/Alert/')
          ) {
            return 'arco-core';
          }
          if (
            normalized.includes('/node_modules/@arco-design/web-react/es/Form/')
            || normalized.includes('/node_modules/@arco-design/web-react/es/DatePicker/')
            || normalized.includes('/node_modules/@arco-design/web-react/es/InputNumber/')
          ) {
            return 'form';
          }
          if (
            normalized.includes('/node_modules/@arco-design/web-react/es/Table/')
            || normalized.includes('/node_modules/@arco-design/web-react/es/Pagination/')
          ) {
            return 'table';
          }
          return undefined;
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
