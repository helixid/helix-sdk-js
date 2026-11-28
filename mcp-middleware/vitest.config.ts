import { configDefaults, defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    environment: 'node',
    // The gate sends audit by itself when HELIX_API_KEY is set: never from a test run with a developer's own key.
    env: { HELIX_API_KEY: '', HELIX_API_URL: '', DEFAULT_HELIX_API_URL: '' },
    // Sample servers are their own workspace packages with their own test runs.
    exclude: [...configDefaults.exclude, 'examples/**'],
    coverage: {
      provider: 'v8',
      reporter: ['text', 'json-summary'],
      include: ['src/**/*.ts'],
      exclude: ['src/index.ts', 'src/**/index.ts', 'src/types.ts'],
    },
  },
});
