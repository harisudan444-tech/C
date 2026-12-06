import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import path from 'path';

// https://vitejs.dev/config/
export default defineConfig({
  plugins: [react()],
  optimizeDeps: {
    exclude: ['quickjs-emscripten'],
  },
  worker: {
    format: 'es',
  },
  build: {
    rollupOptions: {
      output: {
        manualChunks(id) {
          if (id.includes('node_modules')) {
            if (
              id.includes('/react/') ||
              id.includes('\\react\\') ||
              id.includes('/react-dom/') ||
              id.includes('\\react-dom\\') ||
              id.includes('react-router') ||
              id.includes('@remix-run')
            ) {
              return 'vendor-react';
            }
            if (id.includes('lucide-react')) {
              return 'vendor-icons';
            }
            if (
              id.includes('recharts') ||
              id.includes('victory-vendor') ||
              id.includes('/d3-') ||
              id.includes('\\d3-')
            ) {
              return 'vendor-charts';
            }
            if (id.includes('framer-motion')) {
              return 'vendor-motion';
            }
            if (id.includes('reactflow') || id.includes('@monaco-editor')) {
              return 'vendor-studio';
            }
            if (id.includes('quickjs-emscripten') || id.includes('sql.js')) {
              return 'vendor-wasm';
            }
            return undefined;
          }
          if (
            id.includes('/src/simulation/') ||
            id.includes('\\src\\simulation\\') ||
            id.includes('/src/sandbox/') ||
            id.includes('\\src\\sandbox\\')
          ) {
            return 'cybersim-sim-engine';
          }
          if (
            id.includes('/src/data/') ||
            id.includes('\\src\\data\\') ||
            id.includes('/src/scenarios/') ||
            id.includes('\\src\\scenarios\\')
          ) {
            return 'cybersim-content';
          }
          return undefined;
        },
      },
    },
  },
  resolve: {
    alias: {
      '@': path.resolve(__dirname, './src'),
    },
  },
  server: {
    host: '0.0.0.0',
    port: 5173,
    proxy: {
      '/ws': {
        target: 'http://localhost:8000',
        ws: true,
      },
      '/api': {
        target: 'http://localhost:8000',
      },
    },
  },
});
