import { defineConfig } from 'vitest/config';

export default defineConfig({
    test: {
        include: ['test/**/*.test.ts'],
        environment: 'node',
        // PBKDF2 with 600 000 iterations per unlock.
        testTimeout: 30_000,
        hookTimeout: 30_000,
    },
});
