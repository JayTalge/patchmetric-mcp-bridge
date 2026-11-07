import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import type { CallToolResult } from '@modelcontextprotocol/sdk/types.js';
import { ErrorCode, McpError } from '@modelcontextprotocol/sdk/types.js';
import { beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { generateTeamKey } from '../src/zk-core/crypto';
import {
    sealTrustStore,
    withTrusted,
} from '../src/zk-core/signing';
import {
    makeTestUser,
    memberKeysOf,
} from '../src/zk-core/test-users';
import { selfRecipient, signedWrap } from '../src/zk-core/vault';
import { createBridgeServer, RemoteConnection } from '../src/bridge';
import type { Unlocker } from '../src/keys';
import { createUnlocker } from '../src/unlock';
import { decryptAssetSecret } from '../src/zk';
import { FakePatchMetric, PLAIN_SLUG } from './fake-server';
import type { Fixture } from './fixture';
import { makeFixture, PASSPHRASE, TEAM_ID, TEAM_SLUG } from './fixture';

let fx: Fixture;
let fake: FakePatchMetric;
let client: Client;
let unlocks: number;

beforeAll(async () => {
    fx = await makeFixture();
});

async function connect(unlocker?: Unlocker): Promise<Client> {
    const remote = new RemoteConnection(() => fake.transport(), null);
    await remote.ready();
    const base =
        unlocker ??
        createUnlocker({ method: 'passphrase', passphrase: PASSPHRASE });
    const counting: Unlocker = async (request) => {
        unlocks++;

        return base(request);
    };
    const { server } = createBridgeServer(remote, counting);
    const [local, bridgeEnd] = InMemoryTransport.createLinkedPair();
    await server.connect(bridgeEnd);
    const c = new Client({ name: 'test', version: '1' });
    await c.connect(local);

    return c;
}

const call = async (name: string, args: Record<string, unknown>) =>
    (await client.callTool({ name, arguments: args })) as CallToolResult;

const data = (result: CallToolResult) =>
    result.structuredContent as Record<string, any>;

const textOf = (result: CallToolResult) =>
    result.content?.[0]?.type === 'text' ? result.content[0].text : '';

beforeEach(async () => {
    fake = new FakePatchMetric(fx);
    unlocks = 0;
    client = await connect();
});

describe('tool list', () => {
    it('mirrors the remote tools, hides the keyring and adapts write schemas', async () => {
        const { tools } = await client.listTools();
        const names = tools.map((t) => t.name);

        expect(names).not.toContain('get_zk_keyring');
        expect(names).toEqual(
            expect.arrayContaining([
                'get_context',
                'list_assets',
                'create_asset',
            ]),
        );

        const create = tools.find((t) => t.name === 'create_asset')!;
        expect(Object.keys(create.inputSchema.properties ?? {})).toEqual(
            expect.arrayContaining(['name', 'notes', 'short_name']),
        );
        expect(create.inputSchema.properties).not.toHaveProperty('zk_payload');
        expect(create.inputSchema.properties).not.toHaveProperty('uuid');
        expect(create.outputSchema).toBeUndefined();
        expect(create.description).toMatch(/Ende-zu-Ende/);
    });
});

describe('encrypted team', () => {
    it('creates an asset without the server seeing plaintext', async () => {
        const result = await call('create_asset', {
            team: TEAM_SLUG,
            name: 'db.kunde-mueller.de',
            short_name: 'DB 1',
            notes: 'Root-Passwort im Tresor',
            addresses: ['10.1.2.3'],
            ports: ['5432/tcp postgres'],
            tags: ['prod'],
        });

        expect(result.isError).toBeFalsy();

        const sent = fake.calls.find((c) => c.name === 'create_asset')!.args;
        expect(sent).not.toHaveProperty('notes');
        expect(sent).not.toHaveProperty('addresses');
        expect(sent).not.toHaveProperty('short_name');
        expect(sent.name).toBe('DB 1');
        expect(sent.tags).toEqual(['prod']);
        expect(JSON.stringify(fake.calls)).not.toMatch(
            /kunde-mueller|Tresor|10\.1\.2\.3/,
        );

        const stored = fake.assets[0];
        expect(
            await decryptAssetSecret(stored.zk_payload!, () => fx.teamKey, {
                teamId: TEAM_ID,
                uuid: stored.uuid,
            }),
        ).toEqual({
            name: 'db.kunde-mueller.de',
            notes: 'Root-Passwort im Tresor',
            addresses: ['10.1.2.3'],
            ports: ['5432/tcp postgres'],
        });

        // The answer comes back decrypted, in structured and text form.
        expect(data(result).asset).toMatchObject({
            name: 'db.kunde-mueller.de',
            short_name: 'DB 1',
            notes: { untrusted: 'Root-Passwort im Tresor' },
            addresses: ['10.1.2.3'],
            decrypted: true,
        });
        expect(JSON.parse(textOf(result)).asset.name).toBe(
            'db.kunde-mueller.de',
        );
        expect(unlocks).toBe(1);
    });

    it('asks for a short name instead of leaking the real one', async () => {
        const result = await call('create_asset', {
            team: TEAM_SLUG,
            name: 'secret-host',
        });

        expect(result.isError).toBe(true);
        expect(textOf(result)).toMatch(/short_name/);
        expect(fake.calls.some((c) => c.name === 'create_asset')).toBe(false);
    });

    it('rejects invalid addresses locally', async () => {
        const result = await call('create_asset', {
            team: TEAM_SLUG,
            name: 'x',
            short_name: 'X',
            addresses: ['http://example.com/'],
        });

        expect(result.isError).toBe(true);
        expect(textOf(result)).toMatch(/„addresses“/);
    });

    it('merges a partial update with the current ciphertext', async () => {
        await call('create_asset', {
            team: TEAM_SLUG,
            name: 'web-01.intern',
            short_name: 'Web',
            notes: 'alt',
            addresses: ['web-01.intern.example'],
            ports: ['443'],
        });
        const id = fake.assets[0].id;

        const result = await call('update_asset', {
            team: TEAM_SLUG,
            asset_id: id,
            notes: 'neu',
        });

        expect(result.isError).toBeFalsy();
        expect(data(result).asset).toMatchObject({
            name: 'web-01.intern',
            notes: { untrusted: 'neu' },
            addresses: ['web-01.intern.example'],
            ports: ['443/tcp'],
            short_name: 'Web',
        });
        const sent = fake.calls.filter((c) => c.name === 'update_asset')[0]
            .args;
        expect(sent).not.toHaveProperty('notes');
        expect(sent).not.toHaveProperty('name');
        expect(sent.zk_payload).toMatch(/^zk1:1:/);
    });

    it('renames only the short name without touching the ciphertext', async () => {
        await call('create_asset', {
            team: TEAM_SLUG,
            name: 'n',
            short_name: 'A',
        });
        const payload = fake.assets[0].zk_payload;

        await call('update_asset', {
            team: TEAM_SLUG,
            asset_id: fake.assets[0].id,
            short_name: 'B',
        });

        expect(fake.assets[0].name).toBe('B');
        expect(fake.assets[0].zk_payload).toBe(payload);
    });

    it('decrypts lists and searches them locally', async () => {
        for (const [name, short] of [
            ['mail.firma.de', 'Mail'],
            ['shop.firma.de', 'Shop'],
            ['intranet', 'Intra'],
        ]) {
            await call('create_asset', {
                team: TEAM_SLUG,
                name,
                short_name: short,
            });
        }

        const list = data(await call('list_assets', { team: TEAM_SLUG }));
        expect(list.assets.map((a: { name: string }) => a.name)).toEqual([
            'mail.firma.de',
            'shop.firma.de',
            'intranet',
        ]);

        const found = data(
            await call('list_assets', { team: TEAM_SLUG, query: 'FIRMA' }),
        );
        expect(found.total).toBe(2);
        expect(found.search).toMatch(/Lokal/);
        // The search text never reached the server.
        expect(
            fake.calls
                .filter((c) => c.name === 'list_assets')
                .every((c) => !('query' in c.args)),
        ).toBe(true);
    });

    it('unlocks once per process', async () => {
        await call('create_asset', {
            team: TEAM_SLUG,
            name: 'a',
            short_name: 'A',
        });
        await call('list_assets', { team: TEAM_SLUG });
        await call('get_asset', { team: TEAM_SLUG, asset_id: 1 });

        expect(unlocks).toBe(1);
    });

    it('reports a wrong passphrase from the environment once', async () => {
        client = await connect(
            createUnlocker({
                method: 'passphrase',
                passphrase: 'wrong wrong wrong',
            }),
        );
        const result = await call('create_asset', {
            team: TEAM_SLUG,
            name: 'a',
            short_name: 'A',
        });

        expect(result.isError).toBe(true);
        expect(textOf(result)).toMatch(/PATCHMETRIC_ZK_PASSPHRASE/);
    });

    it('unlocks with the recovery key', async () => {
        client = await connect(
            createUnlocker({
                method: 'recovery',
                recoveryKey: fx.recoveryKey.toLowerCase(),
            }),
        );

        expect(
            (
                await call('create_asset', {
                    team: TEAM_SLUG,
                    name: 'a',
                    short_name: 'A',
                })
            ).isError,
        ).toBeFalsy();
    });
});

describe('signed team key wraps', () => {
    const useKeyring = async (keyring: Record<string, unknown>) => {
        fake = new FakePatchMetric({
            ...fx,
            keyring: keyring as Fixture['keyring'],
        });
        client = await connect();
    };

    it('refuses a team key planted by the server, with a German reason', async () => {
        // The server wraps a key of its choice for the user's public key
        // and signs it with a key of its own, posing as another member.
        const attacker = await makeTestUser(99);
        const planted = await signedWrap(
            generateTeamKey(),
            selfRecipient(fx.keys),
            TEAM_ID,
            1,
            attacker,
        );
        await useKeyring({
            ...fx.keyring,
            wraps: [{ key_version: 1, signed_by: 99, ...planted }],
        });

        const result = await call('create_asset', {
            team: TEAM_SLUG,
            name: 'geheim',
            short_name: 'A',
        });
        expect(result.isError).toBe(true);
        expect(textOf(result)).toMatch(
            /Version 1\) wird nicht verwendet.*Fingerabdruck/,
        );
        expect(fake.assets).toHaveLength(0);

        // attributed to the user themself, the signature does not verify
        await useKeyring({
            ...fx.keyring,
            wraps: [
                { key_version: 1, signed_by: fx.keyring.user_id, ...planted },
            ],
        });
        const forged = await call('create_asset', {
            team: TEAM_SLUG,
            name: 'geheim',
            short_name: 'A',
        });
        expect(textOf(forged)).toMatch(/passt nicht zu seiner Signatur/);
        expect(fake.assets).toHaveLength(0);
    });

    it('refuses unsigned wraps and keys not yet updated for signing', async () => {
        const { signature, signed_by, key_commitment, ...unsigned } =
            fx.keyring.wraps[0];
        void signature;
        void signed_by;
        void key_commitment;
        await useKeyring({ ...fx.keyring, wraps: [unsigned] });
        expect(
            textOf(
                await call('create_asset', {
                    team: TEAM_SLUG,
                    name: 'a',
                    short_name: 'A',
                }),
            ),
        ).toMatch(/nicht signiert/);

        await useKeyring({
            ...fx.keyring,
            signing_public_key: null,
            signing_key: null,
            trust_store: null,
        });
        expect(
            textOf(
                await call('create_asset', {
                    team: TEAM_SLUG,
                    name: 'a',
                    short_name: 'A',
                }),
            ),
        ).toMatch(/einmal im Browser/);
    });

    it('accepts a grant from a member in the trust store', async () => {
        const owner = await makeTestUser(1);
        const raw = generateTeamKey();
        const grant = await signedWrap(
            raw,
            selfRecipient(fx.keys),
            TEAM_ID,
            1,
            owner,
        );
        const trust = await sealTrustStore(
            withTrusted(fx.keys.trust, memberKeysOf(owner)),
            fx.keys.trustKey,
            fx.keyring.user_id,
        );
        await useKeyring({
            ...fx.keyring,
            trust_store: trust,
            wraps: [{ key_version: 1, signed_by: 1, ...grant }],
        });

        const result = await call('create_asset', {
            team: TEAM_SLUG,
            name: 'web-01',
            short_name: 'A',
        });
        expect(result.isError).toBeFalsy();
        expect(fake.assets[0].zk_payload).toMatch(/^zk1:1:/);
    });
});

describe('plain team', () => {
    it('passes through without unlocking', async () => {
        const result = await call('create_asset', {
            team: PLAIN_SLUG,
            name: 'web',
            short_name: 'ignored',
            notes: 'klar',
            addresses: ['1.2.3.4'],
        });

        expect(result.isError).toBeFalsy();
        const sent = fake.calls.find((c) => c.name === 'create_asset')!.args;
        expect(sent).toEqual({
            team: PLAIN_SLUG,
            name: 'web',
            notes: 'klar',
            addresses: ['1.2.3.4'],
        });
        expect(data(result).asset.notes).toEqual({ untrusted: 'klar' });
        expect(unlocks).toBe(0);
    });

    it('keeps the server search', async () => {
        await call('list_assets', { team: PLAIN_SLUG, query: 'web' });

        expect(fake.calls.at(-1)).toEqual({
            name: 'list_assets',
            args: { team: PLAIN_SLUG, query: 'web' },
        });
    });
});

describe('server without zero-knowledge support', () => {
    it('is a pure pass-through', async () => {
        const original = fake.tools.bind(fake);
        fake.tools = () =>
            original().filter((t) => t.name !== 'get_zk_keyring');
        client = await connect();

        await call('create_asset', {
            team: TEAM_SLUG,
            name: 'x',
            short_name: 'y',
            notes: 'n',
        });

        expect(fake.calls.find((c) => c.name === 'create_asset')!.args).toEqual(
            {
                team: TEAM_SLUG,
                name: 'x',
                notes: 'n',
            },
        );
        expect(fake.calls.some((c) => c.name === 'get_zk_keyring')).toBe(false);
    });
});

describe('connection not marked as "Lokale MCP-Brücke"', () => {
    const hintOf = (result: CallToolResult) =>
        (result.content ?? [])
            .map((c) => (c.type === 'text' ? c.text : ''))
            .join('\n');

    const zkAsset = () =>
        fake.add({
            uuid: '0b4a3c1e-2f5d-4e6a-9b7c-8d9e0f1a2b3c',
            team: TEAM_SLUG,
            name: 'Server 1',
            zk_payload: 'zk1:1:AAAA',
            notes: null,
            addresses: [],
            ports: [],
            tags: [],
        });

    it('tells the user to turn on the local bridge when the keyring tool is missing', async () => {
        const original = fake.tools.bind(fake);
        fake.tools = () =>
            original().filter((t) => t.name !== 'get_zk_keyring');
        client = await connect();
        const asset = zkAsset();

        const read = await call('get_asset', {
            team: TEAM_SLUG,
            asset_id: asset.id,
        });
        expect(hintOf(read)).toContain('Lokale MCP-Brücke');
        expect(hintOf(read)).toContain('Einstellungen → KI-Agenten');

        const write = await call('create_asset', {
            team: TEAM_SLUG,
            name: 'x',
            short_name: 'y',
            notes: 'geheim',
        });
        expect(write.isError).toBe(true);
        expect(hintOf(write)).toContain('Lokale MCP-Brücke');

        // Plain teams stay a pure pass-through.
        const plain = await call('list_assets', { team: PLAIN_SLUG });
        expect(hintOf(plain)).not.toContain('Lokale MCP-Brücke');
    });

    it('explains a keyring that disappeared after connecting', async () => {
        const original = fake.call.bind(fake);
        fake.call = (name, args) => {
            if (name === 'get_zk_keyring') {
                throw new McpError(
                    ErrorCode.InvalidParams,
                    'Tool [get_zk_keyring] not found.',
                );
            }

            return original(name, args);
        };

        const write = await call('create_asset', {
            team: TEAM_SLUG,
            name: 'web-01',
            short_name: 'Server 1',
        });

        expect(write.isError).toBe(true);
        expect(textOf(write)).toContain('Lokale MCP-Brücke');
        expect(fake.calls.some((c) => c.name === 'create_asset')).toBe(false);
    });

    it('passes the server’s refusal of the keyring on', async () => {
        const original = fake.call.bind(fake);
        fake.call = (name, args) =>
            name === 'get_zk_keyring'
                ? {
                      isError: true,
                      content: [
                          {
                              type: 'text',
                              text: 'Zu viele Abrufe des Schlüsselbunds.',
                          },
                      ],
                  }
                : original(name, args);

        const write = await call('create_asset', {
            team: TEAM_SLUG,
            name: 'web-01',
            short_name: 'Server 1',
        });

        expect(write.isError).toBe(true);
        expect(textOf(write)).toContain('Zu viele Abrufe');
    });
});
