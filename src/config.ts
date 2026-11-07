/**
 * Settings and the on-disk store. Only OAuth data (client registration,
 * tokens) is written, to the user's config directory with 0600 permissions
 * — never a passphrase, recovery key, private key or team key.
 */
import { createHash } from 'node:crypto';
import {
    chmod,
    mkdir,
    readFile,
    rename,
    rm,
    writeFile,
} from 'node:fs/promises';
import { homedir } from 'node:os';
import { join } from 'node:path';

export const DEFAULT_URL = 'https://patchmetric.de';

/** The remote MCP endpoint from PATCHMETRIC_URL (base URL or …/mcp). */
export function serverUrl(env: NodeJS.ProcessEnv = process.env): URL {
    const raw = (env.PATCHMETRIC_URL ?? DEFAULT_URL).trim();
    const url = new URL(raw);
    const loopback = ['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname);

    if (url.protocol !== 'https:' && !(url.protocol === 'http:' && loopback)) {
        throw new Error('PATCHMETRIC_URL muss https:// verwenden.');
    }

    if (!url.pathname.replace(/\/+$/, '').endsWith('/mcp')) {
        url.pathname = url.pathname.replace(/\/+$/, '') + '/mcp';
    }

    url.search = '';
    url.hash = '';

    return url;
}

export function configDir(env: NodeJS.ProcessEnv = process.env): string {
    if (env.PATCHMETRIC_BRIDGE_CONFIG_DIR) {
        return env.PATCHMETRIC_BRIDGE_CONFIG_DIR;
    }

    if (process.platform === 'darwin') {
        return join(
            homedir(),
            'Library',
            'Application Support',
            'patchmetric-mcp-bridge',
        );
    }

    if (process.platform === 'win32') {
        return join(
            env.APPDATA ?? join(homedir(), 'AppData', 'Roaming'),
            'patchmetric-mcp-bridge',
        );
    }

    return join(
        env.XDG_CONFIG_HOME ?? join(homedir(), '.config'),
        'patchmetric-mcp-bridge',
    );
}

/** JSON file per server, written atomically with owner-only permissions. */
export class JsonStore<T extends object> {
    readonly path: string;

    constructor(dir: string, server: URL) {
        const id = createHash('sha256')
            .update(server.href)
            .digest('hex')
            .slice(0, 16);
        this.path = join(dir, `auth-${id}.json`);
    }

    async read(): Promise<Partial<T>> {
        try {
            const data = JSON.parse(
                await readFile(this.path, 'utf8'),
            ) as unknown;

            return typeof data === 'object' && data !== null
                ? (data as Partial<T>)
                : {};
        } catch {
            return {};
        }
    }

    async write(data: Partial<T>): Promise<void> {
        const dir = join(this.path, '..');
        await mkdir(dir, { recursive: true, mode: 0o700 });
        const tmp = `${this.path}.${process.pid}.tmp`;
        await writeFile(tmp, JSON.stringify(data, null, 2), { mode: 0o600 });
        await chmod(tmp, 0o600);
        await rename(tmp, this.path);
    }

    async update(patch: Partial<T>): Promise<void> {
        await this.write({ ...(await this.read()), ...patch });
    }

    async clear(): Promise<void> {
        await rm(this.path, { force: true });
    }
}
