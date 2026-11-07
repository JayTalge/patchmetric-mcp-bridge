// Bundles the bridge and the repo's zero-knowledge modules
// (src/zk-core) into one ESM file; the MCP SDK stays a dependency.
import { chmod } from 'node:fs/promises';
import { build } from 'esbuild';

await build({
    entryPoints: ['src/cli.ts'],
    outfile: 'dist/cli.js',
    bundle: true,
    platform: 'node',
    format: 'esm',
    target: 'node20',
    external: ['@modelcontextprotocol/sdk'],
    banner: { js: '#!/usr/bin/env node' },
    legalComments: 'none',
    logLevel: 'info',
});

await chmod('dist/cli.js', 0o755);
