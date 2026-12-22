import { defineConfig } from 'vite';
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide';
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit';

export default defineConfig({
  // The Python runner needs modern JavaScript.
  build: { target: 'es2022' },
  worker: { format: 'es' as const },
  plugins: [
    pyodideAssets(),
    pythonKit({ directory: 'python', fileName: 'kyberslash-python-kit.zip', prefix: 'kyberslash-python-kit' }),
  ],
  base: '/crypto-lab-kyberslash/',
  // Pin the preview port. Without this, `vite preview` binds its default 4173 —
  // a port a dozen labs in this fleet used to share — so this lab could squat
  // on a sibling's harness even after its own scripts moved off 4173. It also
  // matches the default BASE in scripts/verify-ui*.mjs.
  preview: { port: 4705, strictPort: true },
});