import { beforeAll, describe, expect, it } from 'vitest';
import { parseKeyring } from '../src/contract';
import { BridgeError } from '../src/keys';
import type { TeamKeys } from '../src/keys';
import { clean, untrusted } from '../src/text';
import type { KeySource } from '../src/transform';
import { assetSecretOf, decryptResult, encryptSecret } from '../src/transform';
import { decryptAssetSecret } from '../src/zk';
import type { Fixture } from './fixture';
import { makeFixture, TEAM_ID, TEAM_SLUG } from './fixture';

let fx: Fixture;
let team: TeamKeys;
let keys: KeySource;

const UUID_A = '0b0f6f7e-3f43-4c2a-9d5b-1d6c2f2b7a01';
const UUID_B = '9a1c5f3e-7b2d-4e8f-a6c1-3d2e1f0a9b02';
const UUID_G = '5e4d3c2b-1a09-4f8e-8d7c-6b5a4f3e2d03';

beforeAll(async () => {
    fx = await makeFixture();
    team = {
        team: TEAM_SLUG,
        teamId: TEAM_ID,
        enabled: true,
        keyVersion: 1,
        keyFor: (v) => (v === 1 ? fx.teamKey : null),
    };
    keys = {
        forTeam: async () => team,
        forTeamId: async (id) => {
            if (id !== TEAM_ID) {
                throw new Error('unknown team');
            }

            return team;
        },
    };
});

describe('decryptResult', () => {
    it('replaces encrypted assets and groups by their plaintext', async () => {
        const result = {
            team: TEAM_SLUG,
            total: 1,
            assets: [
                {
                    id: 1,
                    uuid: UUID_A,
                    name: 'Server 1',
                    short_name: 'Server 1',
                    encrypted: true,
                    notes: null,
                    addresses: [],
                    ports: [],
                    tags: ['prod'],
                    zk: await fx.assetZk(
                        {
                            name: 'db-kunde-mueller.example.com',
                            notes: 'Wartung \u202Edienstags',
                            addresses: ['10.0.0.5'],
                            ports: ['5432/tcp postgres'],
                        },
                        UUID_A,
                    ),
                    groups: [
                        {
                            id: 3,
                            uuid: UUID_G,
                            name: 'Kunde A',
                            short_name: 'Kunde A',
                            encrypted: true,
                            zk: await fx.groupZk('Müller GmbH', UUID_G),
                        },
                    ],
                },
            ],
        };

        const out = (await decryptResult(result, keys)) as typeof result;
        const asset = out.assets[0] as Record<string, unknown>;

        expect(asset.name).toBe('db-kunde-mueller.example.com');
        expect(asset.short_name).toBe('Server 1');
        expect(asset.notes).toEqual({ untrusted: 'Wartung dienstags' });
        expect(asset.addresses).toEqual(['10.0.0.5']);
        expect(asset.ports).toEqual(['5432/tcp postgres']);
        expect(asset.tags).toEqual(['prod']);
        expect(asset.decrypted).toBe(true);
        expect(asset).not.toHaveProperty('zk');
        expect(out.assets[0].groups[0]).toMatchObject({
            name: 'Müller GmbH',
            short_name: 'Kunde A',
            decrypted: true,
        });
        expect(out.assets[0].groups[0]).not.toHaveProperty('zk');
    });

    it('only sets the fields an asset reference already has', async () => {
        const out = (await decryptResult(
            {
                team: TEAM_SLUG,
                findings: [
                    {
                        id: 9,
                        asset: {
                            id: 1,
                            uuid: UUID_A,
                            name: 'Server 1',
                            encrypted: true,
                            zk: await fx.assetZk(
                                {
                                    name: 'web-01',
                                    notes: 'geheim',
                                    addresses: [],
                                    ports: [],
                                },
                                UUID_A,
                            ),
                        },
                    },
                ],
            },
            keys,
        )) as { findings: { asset: Record<string, unknown> }[] };

        expect(out.findings[0].asset).toEqual({
            id: 1,
            uuid: UUID_A,
            name: 'web-01',
            short_name: 'Server 1',
            encrypted: true,
            decrypted: true,
        });
    });

    it('rejects a ciphertext moved to another record (AAD)', async () => {
        const zk = await fx.assetZk(
            { name: 'a', notes: null, addresses: [], ports: [] },
            UUID_A,
        );
        const out = (await decryptResult(
            {
                uuid: UUID_B,
                name: 'X',
                zk: { ...zk, record_id: UUID_B },
            },
            keys,
        )) as Record<string, unknown>;

        expect(out.name).toBe('X');
        expect(out.decrypted).toBe(false);
        expect(out.decrypt_error).toMatch(/Entschlüsselung fehlgeschlagen/);
        expect(out).not.toHaveProperty('zk');
    });

    it('flags contradicting metadata as invalid', async () => {
        const zk = await fx.assetZk(
            { name: 'a', notes: null, addresses: [], ports: [] },
            UUID_A,
        );
        const out = (await decryptResult(
            { uuid: UUID_B, name: 'X', zk },
            keys,
        )) as Record<string, unknown>;

        expect(out.decrypted).toBe(false);
        expect(out.decrypt_error).toMatch(/Unbekanntes Format/);
    });

    it('reports a missing key version', async () => {
        const zk = await fx.assetZk(
            { name: 'a', notes: null, addresses: [], ports: [] },
            UUID_A,
        );
        const out = (await decryptResult(
            {
                uuid: UUID_A,
                name: 'X',
                zk: {
                    ...zk,
                    key_version: 2,
                    payload: zk.payload.replace(/^zk1:1:/, 'zk1:2:'),
                },
            },
            keys,
        )) as Record<string, unknown>;

        expect(out.decrypt_error).toMatch(/Kein Schlüssel/);
    });

    it('leaves plain results untouched', async () => {
        const plain = {
            team: 'other',
            assets: [{ id: 1, name: 'web', notes: { untrusted: 'n' } }],
        };

        expect(await decryptResult(plain, keys)).toEqual(plain);
    });
});

describe('encryptSecret', () => {
    it('round-trips through the repo crypto', async () => {
        const payload = await encryptSecret(
            {
                name: '  web-01 ',
                notes: 'Notiz',
                addresses: ['Example.COM.', '2001:DB8::1'],
                ports: ['443/TCP https', '22'],
            },
            team,
            UUID_A,
        );

        expect(payload).toMatch(/^zk1:1:/);
        expect(
            await decryptAssetSecret(payload, team.keyFor, {
                teamId: TEAM_ID,
                uuid: UUID_A,
            }),
        ).toEqual({
            name: 'web-01',
            notes: 'Notiz',
            addresses: ['example.com', '2001:db8::1'],
            ports: ['443/tcp https', '22/tcp'],
        });
    });

    it('validates like the web form, in German', async () => {
        await expect(
            encryptSecret(
                {
                    name: 'x',
                    notes: null,
                    addresses: ['https://example.com/path'],
                    ports: ['99999'],
                },
                team,
                UUID_A,
            ),
        ).rejects.toThrow(
            /^Ungültige Eingabe – (?=.*„addresses“: Gib eine Domain)(?=.*„ports“: Gib einen Port)/,
        );
    });

    it('needs the current team key', async () => {
        await expect(
            encryptSecret(
                { name: 'x', notes: null, addresses: [], ports: [] },
                { ...team, keyVersion: 2 },
                UUID_A,
            ),
        ).rejects.toBeInstanceOf(BridgeError);
    });

    it('reads the current secret of a get_asset object', async () => {
        const secret = {
            name: 'n',
            notes: 'x',
            addresses: [],
            ports: ['1/udp'],
        };

        expect(
            await assetSecretOf(
                { uuid: UUID_A, zk: await fx.assetZk(secret, UUID_A) },
                keys,
            ),
        ).toEqual(secret);
        expect(await assetSecretOf({ uuid: UUID_A, name: 'plain' }, keys)).toBe(
            null,
        );
    });
});

describe('parseKeyring', () => {
    it('reads the flat server shape', () => {
        const ring = parseKeyring(fx.keyring);

        expect(ring).toMatchObject({
            team: TEAM_SLUG,
            teamId: TEAM_ID,
            enabled: true,
            keyVersion: 1,
        });
        expect(ring?.bundle?.methods.map((m) => m.method)).toEqual([
            'passphrase',
            'recovery',
        ]);
        expect(ring?.wraps).toHaveLength(1);
    });

    it('reads the nested web endpoint shape', () => {
        const ring = parseKeyring({
            team: TEAM_SLUG,
            user_id: 42,
            enabled: false,
            key: {
                public_key: fx.keyring.public_key,
                created_at: null,
                methods: fx.keyring.methods,
            },
            team_key: {
                team_id: TEAM_ID,
                key_version: 1,
                wraps: fx.keyring.wraps,
            },
        });

        expect(ring).toMatchObject({
            teamId: TEAM_ID,
            enabled: false,
            keyVersion: 1,
        });
        expect(ring?.bundle?.public_key).toBe(fx.keyring.public_key);
    });

    it('rejects garbage', () => {
        expect(parseKeyring(null)).toBeNull();
        expect(parseKeyring({ team: 'x' })).toBeNull();
    });
});

describe('text hygiene', () => {
    it('strips bidi, zero-width and tag characters', () => {
        expect(clean('a\u202Eb\u200Bc\u{E0041}d\u0007e')).toBe('abcde');
        expect(clean('👨\u200D👩')).toBe('👨\u200D👩');
        expect(untrusted('')).toBeNull();
        expect(untrusted('x'.repeat(600))?.untrusted).toHaveLength(501);
    });
});
