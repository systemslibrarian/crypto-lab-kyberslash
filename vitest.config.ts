import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    // Unit tests live in src/. The Playwright a11y suite under e2e/ must never
    // be collected by Vitest (it uses @playwright/test, not vitest).
    include: ['src/**/*.test.ts'],
    exclude: ['e2e/**', 'node_modules/**', 'dist/**'],
    environment: 'node',
    // The test with 20,000 patched queries needs several seconds of computing time. On a busy machine
    // the default limit of 5 seconds stops it before it has finished.
    testTimeout: 60_000,
  },
});
