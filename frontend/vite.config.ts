import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// API yalnızca yerel FastAPI sunucusuna yönlendirilir; tarayıcı tarafında
// harici bir ağ çağrısı yapılmaz. Üretim derlemesi tamamen statiktir.
const apiProxy = {
  '/api': {
    target: 'http://127.0.0.1:8000',
    changeOrigin: false,
  },
};

export default defineConfig({
  plugins: [react()],
  server: {
    host: '127.0.0.1',
    port: 5173,
    proxy: apiProxy,
  },
  preview: {
    host: '127.0.0.1',
    port: 4173,
    proxy: apiProxy,
  },
  build: {
    target: 'es2020',
    sourcemap: false,
  },
});
