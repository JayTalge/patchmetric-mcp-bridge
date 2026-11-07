import { mkdtemp, stat } from 'node:fs/promises';
import { request } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { browsableUrl } from '../src/browser';
import { JsonStore, serverUrl } from '../src/config';
import { browserUnlocker, takeSecretFromEnv } from '../src/unlock';
import type { UnlockSecret } from '../src/zk';

function send(
    url: string,
    options: {
        method?: string;
        headers?: Record<string, string>;
        body?: string;
    } = {},
): Promise<{ status: number; body: string }> {
    return new Promise((resolve, reject) => {
        const req = request(
            url,
            { method: options.method ?? 'GET', headers: options.headers },
            (res) => {
                let body = '';
                res.setEncoding('utf8');
                res.on('data', (chunk) => (body += chunk));
                res.on('end', () =>
                    resolve({ status: res.statusCode ?? 0, body }),
                );
            },
        );
        req.on('error', reject);
        req.end(options.body);
    });
}

describe('browser unlock page', () => {
    it('accepts the secret only from its own page and retries on errors', async () => {
        const tried: UnlockSecret[] = [];
        let pageUrl = '';
        let opened!: () => void;
        const isOpen = new Promise<void>((resolve) => (opened = resolve));

        const unlocking = browserUnlocker((url) => {
            pageUrl = url;
            opened();
        })({
            fingerprint: 'ABCD 1234',
            methods: ['passphrase', 'recovery'],
            verify: async (secret) => {
                tried.push(secret);

                return secret.method === 'passphrase' &&
                    secret.passphrase === 'richtig richtig'
                    ? null
                    : 'Passphrase oder Wiederherstellungsschlüssel ist falsch.';
            },
        });
        await isOpen;

        const { origin, pathname } = new URL(pageUrl);
        const token = pathname.split('/').pop()!;
        const form = (secret: string, t = token) =>
            new URLSearchParams({
                token: t,
                method: 'passphrase',
                secret,
            }).toString();
        const post = (body: string, headers: Record<string, string> = {}) =>
            send(pageUrl, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/x-www-form-urlencoded',
                    Origin: origin,
                    ...headers,
                },
                body,
            });

        const page = await send(pageUrl);
        expect(page.status).toBe(200);
        expect(page.body).toContain('ABCD 1234');
        expect(page.body).toContain('Wiederherstellungsschlüssel');

        expect((await send(`${origin}/unlock/other`)).status).toBe(404);
        expect((await post(form('x'), { Host: 'evil.example' })).status).toBe(
            403,
        );
        expect(
            (await post(form('x'), { Origin: 'https://evil.example' })).status,
        ).toBe(403);
        expect((await post(form('x', 'A'.repeat(token.length)))).status).toBe(
            403,
        );
        expect(tried).toHaveLength(0);

        const wrong = await post(form('falsch falsch'));
        expect(wrong.status).toBe(200);
        expect(wrong.body).toContain('ist falsch');

        const right = await post(form('richtig richtig'));
        expect(right.body).toContain('entsperrt');
        await unlocking;
        expect(tried).toHaveLength(2);
    });

    it('gives up after the timeout', async () => {
        await expect(
            browserUnlocker(
                () => undefined,
                50,
            )({
                fingerprint: 'x',
                methods: ['passphrase'],
                verify: async () => null,
            }),
        ).rejects.toThrow(/nicht entsperrt/);
    });
});

describe('config', () => {
    it('stores OAuth data owner-only', async () => {
        const dir = join(await mkdtemp(join(tmpdir(), 'pm-bridge-')), 'cfg');
        const store = new JsonStore<{ tokens: { access_token: string } }>(
            dir,
            new URL('https://patchmetric.de/mcp'),
        );

        await store.update({ tokens: { access_token: 't' } });

        expect((await store.read()).tokens?.access_token).toBe('t');

        if (process.platform !== 'win32') {
            expect((await stat(store.path)).mode & 0o777).toBe(0o600);
            expect((await stat(dir)).mode & 0o777).toBe(0o700);
        }

        await store.clear();
        expect(await store.read()).toEqual({});
    });

    it('normalises the server URL and insists on https', () => {
        expect(serverUrl({}).href).toBe('https://patchmetric.de/mcp');
        expect(
            serverUrl({ PATCHMETRIC_URL: 'https://staging.patchmetric.de/' })
                .href,
        ).toBe('https://staging.patchmetric.de/mcp');
        expect(
            serverUrl({ PATCHMETRIC_URL: 'http://localhost:8090/mcp' }).href,
        ).toBe('http://localhost:8090/mcp');
        expect(() =>
            serverUrl({ PATCHMETRIC_URL: 'http://patchmetric.de' }),
        ).toThrow();
    });

    it('takes the secret out of the environment', () => {
        const env: NodeJS.ProcessEnv = {
            PATCHMETRIC_ZK_PASSPHRASE: 'p',
            OTHER: '1',
        };

        expect(takeSecretFromEnv(env)).toEqual({
            method: 'passphrase',
            passphrase: 'p',
        });
        expect(env).toEqual({ OTHER: '1' });
        expect(takeSecretFromEnv({ PATCHMETRIC_ZK_RECOVERY_KEY: 'r' })).toEqual(
            {
                method: 'recovery',
                recoveryKey: 'r',
            },
        );
        expect(takeSecretFromEnv({})).toBeNull();
    });
});

describe('browser opener', () => {
    it('opens only https and loopback http addresses', () => {
        expect(browsableUrl('https://patchmetric.de/oauth/authorize?x=1')).toBe(
            true,
        );
        expect(browsableUrl('http://127.0.0.1:5123/unlock/abc')).toBe(true);
        expect(browsableUrl('http://evil.example/authorize')).toBe(false);
        expect(browsableUrl('file:///etc/passwd')).toBe(false);
        expect(browsableUrl('javascript:alert(1)')).toBe(false);
        expect(browsableUrl('smb://host/share')).toBe(false);
        expect(browsableUrl('https://user:pw@patchmetric.de/')).toBe(false);
        expect(browsableUrl('not a url')).toBe(false);
    });
});
