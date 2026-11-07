/**
 * A fake PatchMetric MCP server speaking the agreed zero-knowledge contract
 * (src/contract.ts). It never sees plaintext of the encrypted team: it
 * rejects plain notes/addresses/ports there and stores only ciphertext.
 */
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import type { CallToolResult } from '@modelcontextprotocol/sdk/types.js';
import {
    CallToolRequestSchema,
    ListToolsRequestSchema,
} from '@modelcontextprotocol/sdk/types.js';
import type { Fixture } from './fixture';
import { TEAM_ID, TEAM_SLUG } from './fixture';

export const PLAIN_SLUG = 'plain';

type StoredAsset = {
    id: number;
    uuid: string;
    team: string;
    name: string;
    zk_payload: string | null;
    notes: string | null;
    addresses: string[];
    ports: string[];
    tags: string[];
};

type Args = Record<string, unknown>;

const teamSchema = { team: { type: 'string', description: 'Kürzel' } };
const fieldSchema = {
    name: { type: 'string' },
    notes: { type: 'string' },
    addresses: { type: 'array', items: { type: 'string' } },
    ports: { type: 'array', items: { type: 'string' } },
    tags: { type: 'array', items: { type: 'string' } },
    uuid: { type: 'string' },
    zk_payload: { type: 'string' },
};

export class FakePatchMetric {
    assets: StoredAsset[] = [];
    calls: { name: string; args: Args }[] = [];
    private nextId = 1;

    constructor(private readonly fx: Fixture) {}

    add(asset: Omit<StoredAsset, 'id'>): StoredAsset {
        const stored = { ...asset, id: this.nextId++ };
        this.assets.push(stored);

        return stored;
    }

    tools() {
        return [
            {
                name: 'get_context',
                inputSchema: { type: 'object' as const, properties: {} },
            },
            {
                name: 'get_zk_keyring',
                inputSchema: {
                    type: 'object' as const,
                    properties: teamSchema,
                },
            },
            {
                name: 'list_assets',
                inputSchema: {
                    type: 'object' as const,
                    properties: {
                        ...teamSchema,
                        query: { type: 'string' },
                        limit: { type: 'integer' },
                        page: { type: 'integer' },
                    },
                },
            },
            {
                name: 'get_asset',
                inputSchema: {
                    type: 'object' as const,
                    properties: {
                        ...teamSchema,
                        asset_id: { type: 'integer' },
                    },
                    required: ['asset_id'],
                },
            },
            {
                name: 'create_asset',
                description: 'Legt ein Asset an.',
                inputSchema: {
                    type: 'object' as const,
                    properties: { ...teamSchema, ...fieldSchema },
                    required: ['name'],
                },
                outputSchema: { type: 'object' as const, properties: {} },
            },
            {
                name: 'update_asset',
                description: 'Ändert ein Asset.',
                inputSchema: {
                    type: 'object' as const,
                    properties: {
                        ...teamSchema,
                        asset_id: { type: 'integer' },
                        ...fieldSchema,
                    },
                    required: ['asset_id'],
                },
            },
        ];
    }

    present(asset: StoredAsset): Record<string, unknown> {
        if (asset.team === TEAM_SLUG) {
            return {
                id: asset.id,
                uuid: asset.uuid,
                name: asset.name,
                short_name: asset.name,
                encrypted: true,
                notes: null,
                addresses: [],
                ports: [],
                tags: asset.tags,
                zk:
                    asset.zk_payload === null
                        ? null
                        : {
                              team_id: TEAM_ID,
                              key_version: 1,
                              payload: asset.zk_payload,
                              record_type: 'asset',
                              record_id: asset.uuid,
                              field: 'inventory',
                          },
            };
        }

        return {
            id: asset.id,
            name: asset.name,
            notes: asset.notes === null ? null : { untrusted: asset.notes },
            addresses: asset.addresses,
            ports: asset.ports,
            tags: asset.tags,
        };
    }

    private ok(data: Record<string, unknown>): CallToolResult {
        return {
            structuredContent: data,
            content: [{ type: 'text', text: JSON.stringify(data) }],
        };
    }

    private fail(text: string): CallToolResult {
        return { isError: true, content: [{ type: 'text', text }] };
    }

    call(name: string, args: Args): CallToolResult {
        this.calls.push({ name, args });
        const team = typeof args.team === 'string' ? args.team : TEAM_SLUG;
        const zk = team === TEAM_SLUG;

        switch (name) {
            case 'get_zk_keyring':
                return this.ok(
                    zk
                        ? this.fx.keyring
                        : {
                              ...this.fx.keyring,
                              team: PLAIN_SLUG,
                              team_id: 8,
                              enabled: false,
                              key_version: null,
                              wraps: [],
                          },
                );

            case 'list_assets': {
                const query =
                    typeof args.query === 'string'
                        ? args.query.toLowerCase()
                        : '';
                const limit = typeof args.limit === 'number' ? args.limit : 50;
                const page = typeof args.page === 'number' ? args.page : 1;
                const all = this.assets.filter(
                    (a) =>
                        a.team === team && a.name.toLowerCase().includes(query),
                );

                return this.ok({
                    team,
                    total: all.length,
                    page,
                    limit,
                    assets: all
                        .slice((page - 1) * limit, page * limit)
                        .map((a) => this.present(a)),
                });
            }

            case 'get_asset': {
                const asset = this.assets.find(
                    (a) => a.id === args.asset_id && a.team === team,
                );

                return asset
                    ? this.ok({ team, asset: this.present(asset) })
                    : this.fail('Asset nicht gefunden.');
            }

            case 'create_asset':
            case 'update_asset': {
                const existing =
                    name === 'update_asset'
                        ? this.assets.find(
                              (a) => a.id === args.asset_id && a.team === team,
                          )
                        : undefined;

                if (name === 'update_asset' && !existing) {
                    return this.fail('Asset nicht gefunden.');
                }

                const plainGiven = (
                    ['notes', 'addresses', 'ports'] as const
                ).some(
                    (f) =>
                        args[f] !== undefined &&
                        args[f] !== null &&
                        !(
                            Array.isArray(args[f]) &&
                            (args[f] as unknown[]).length === 0
                        ),
                );

                if (zk && plainGiven) {
                    return this.fail(
                        'Dieses Team verschlüsselt Notizen, Adressen und Ports Ende-zu-Ende.',
                    );
                }

                if (
                    zk &&
                    args.zk_payload !== undefined &&
                    !/^zk1:1:/.test(String(args.zk_payload))
                ) {
                    return this.fail('Ungültige Eingabe – „zk_payload“');
                }

                if (
                    zk &&
                    name === 'create_asset' &&
                    (typeof args.uuid !== 'string' ||
                        typeof args.zk_payload !== 'string')
                ) {
                    return this.fail('Ungültige Eingabe – „uuid“');
                }

                if (
                    !zk &&
                    (args.zk_payload !== undefined ||
                        args.short_name !== undefined)
                ) {
                    return this.fail('Ungültige Eingabe – unbekanntes Feld');
                }

                const asset =
                    existing ??
                    this.add({
                        uuid:
                            typeof args.uuid === 'string'
                                ? args.uuid
                                : `plain-${this.nextId}`,
                        team,
                        name: String(args.name),
                        zk_payload: null,
                        notes: null,
                        addresses: [],
                        ports: [],
                        tags: [],
                    });

                if (typeof args.name === 'string') {
asset.name = args.name;
}

                if (typeof args.zk_payload === 'string') {
asset.zk_payload = args.zk_payload;
}

                if (Array.isArray(args.tags)) {
asset.tags = args.tags as string[];
}

                if (!zk) {
                    if ('notes' in args) {
asset.notes = (args.notes as string | null) ?? null;
}

                    if (Array.isArray(args.addresses)) {
asset.addresses = args.addresses as string[];
}

                    if (Array.isArray(args.ports)) {
asset.ports = args.ports as string[];
}
                }

                return this.ok({ team, asset: this.present(asset) });
            }

            default:
                return this.ok({
                    teams: [{ slug: TEAM_SLUG }, { slug: PLAIN_SLUG }],
                });
        }
    }

    /** A transport to a fresh server instance, as RemoteConnection wants it. */
    transport(): InMemoryTransport {
        const [client, server] = InMemoryTransport.createLinkedPair();
        const mcp = new Server(
            { name: 'fake-patchmetric', version: '1' },
            { capabilities: { tools: {} }, instructions: 'Fake PatchMetric.' },
        );
        mcp.setRequestHandler(ListToolsRequestSchema, async () => ({
            tools: this.tools(),
        }));
        mcp.setRequestHandler(CallToolRequestSchema, async (req) =>
            this.call(req.params.name, req.params.arguments ?? {}),
        );
        void mcp.connect(server);

        return client;
    }
}
