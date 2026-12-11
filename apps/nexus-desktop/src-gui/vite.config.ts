import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import tauri from '@tauri-apps/cli/vite';
import path from 'path';

export default defineConfig({
  plugins: [react(), tauri()],
  resolve: {
    alias: {
      '@': path.resolve(__dirname, './src'),
    },
  },
  build: {
    outDir: '../src-tauri/gen/dist',
    emptyOutDir: true,
  },
  server: {
    port: 5173,
    strictPort: true,
  },
});
