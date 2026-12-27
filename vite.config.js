import { resolve } from 'node:path';
import { defineConfig } from 'vite';
import { adminAuthVitePlugin } from './server/admin-auth.mjs';

export default defineConfig({
  plugins: [adminAuthVitePlugin()],
  server: {
    port: 5173,
    open: false,
    strictPort: false,
  },
  build: {
    rollupOptions: {
      input: {
        main: resolve(import.meta.dirname, 'index.html'),
        formatPrizes: resolve(import.meta.dirname, 'format-prizes.html'),
        guidelines: resolve(import.meta.dirname, 'guidelines.html'),
        register: resolve(import.meta.dirname, 'register.html'),
      },
    },
  },
});
