/**
 * Per-tool behaviour of the bridge: which tools it mirrors, how it rewrites
 * their schemas, arguments and results. Teams without end-to-end
 * encryption pass through unchanged (except the bridge-only short_name).
 */
import { randomUUID } from 'node:crypto';
import type { CallToolResult, Tool } from '@modelcontextprotocol/sdk/types.js';
import {
    ASSET_WRITE_TOOLS,
    assetOf,
    containsEncrypted,
    DEVICE_WRITE_TOOLS,
    isObject,
    KEYRING_TOOL,
    LIST_ASSETS_TOOL,
    LOCAL_BRIDGE_HINT,
    READ_ASSET_TOOL,
    REMOTE_ONLY_ARGS,
    SECRET_FIELDS,
    SHORT_NAME_ARG,
} from './contract';
import type { TeamKeys } from './keys';
import { BridgeError } from './keys';
import type { KeySource, SecretInput } from './transform';
import {
    assetSecretOf,
    decryptResult,
    encryptSecret,
    stringList,
} from './transform';
import { MAX_NAME_LENGTH } from './zk';

export type Args = Record<string, unknown>;

export interface Remote {
    callTool(name: string, args: Args): Promise<CallToolResult>;
    hasTool(name: string): boolean;
}

export interface BridgeKeys extends KeySource {
    invalidate(): void;
}

const WRITE_TOOLS: readonly string[] = [
    ...ASSET_WRITE_TOOLS,
    ...DEVICE_WRITE_TOOLS,
];

/** list_assets in encrypted teams: pages fetched for a local search. */
const SEARCH_PAGE_SIZE = 200;
const SEARCH_MAX_PAGES = 25;

const ZK_NOTE =
    ' In Teams mit Ende-zu-Ende-Verschlüsselung verschlüsselt die lokale PatchMetric-Bridge Name, Notizen, Adressen und Ports auf diesem Rechner; „short_name“ ist der Kurzname, den der PatchMetric-Server im Klartext sieht (für Alarme, Exporte und das Audit-Log) – er sollte den echten Namen nicht verraten.';

const SHORT_NAME_SCHEMA = {
    type: 'string',
    description:
        'Nur Teams mit Ende-zu-Ende-Verschlüsselung: Kurzname, den der Server im Klartext sieht (höchstens 255 Zeichen). Beim Anlegen eines Assets Pflicht, bei Geräten optional.',
};

export function bridgeTools(remoteTools: Tool[]): Tool[] {
    return remoteTools
        .filter((tool) => tool.name !== KEYRING_TOOL)
        .map((tool) => {
            // The bridge adds fields (short_name, decrypted …): a declared
            // output schema of the server would no longer match.
            const mirrored: Tool = { ...tool };
            delete mirrored.outputSchema;

            if (!WRITE_TOOLS.includes(tool.name)) {
                return mirrored;
            }

            const properties = {
                ...((tool.inputSchema.properties ?? {}) as Record<
                    string,
                    object
                >),
            };

            for (const arg of REMOTE_ONLY_ARGS) {
                delete properties[arg];
            }

            properties[SHORT_NAME_ARG] = SHORT_NAME_SCHEMA;

            return {
                ...mirrored,
                description: (tool.description ?? '') + ZK_NOTE,
                inputSchema: {
                    ...tool.inputSchema,
                    properties,
                    ...(tool.inputSchema.required
                        ? {
                              required: tool.inputSchema.required.filter(
                                  (r) =>
                                      !(
                                          REMOTE_ONLY_ARGS as readonly string[]
                                      ).includes(r),
                              ),
                          }
                        : {}),
                },
            };
        });
}

export function errorResult(text: string): CallToolResult {
    return { isError: true, content: [{ type: 'text', text }] };
}

function structuredOf(result: CallToolResult): unknown {
    if (result.structuredContent !== undefined) {
        return result.structuredContent;
    }

    for (const item of result.content ?? []) {
        if (item.type === 'text') {
            try {
                return JSON.parse(item.text) as unknown;
            } catch {
                return undefined;
            }
        }
    }

    return undefined;
}

/**
 * Without the keyring tool (connection not marked as "Lokale MCP-Brücke"):
 * a result with ciphertexts, or the server refusing plaintext in an
 * end-to-end encrypted team, gets LOCAL_BRIDGE_HINT instead of passing
 * through silently.
 */
function needsLocalBridge(result: CallToolResult): boolean {
    if (result.isError) {
        return (result.content ?? []).some(
            (item) => item.type === 'text' && /Ende-zu-Ende/.test(item.text),
        );
    }

    return containsEncrypted(structuredOf(result));
}

/** Decrypts structuredContent and every JSON text item of a result. */
export async function decryptToolResult(
    result: CallToolResult,
    keys: KeySource,
): Promise<CallToolResult> {
    const out: CallToolResult = { ...result };

    if (isObject(result.structuredContent)) {
        out.structuredContent = (await decryptResult(
            result.structuredContent,
            keys,
        )) as Record<string, unknown>;
    }

    if (Array.isArray(result.content)) {
        out.content = await Promise.all(
            result.content.map(async (item) => {
                if (item.type !== 'text' || !/^\s*[[{]/.test(item.text)) {
                    return item;
                }

                let parsed: unknown;

                try {
                    parsed = JSON.parse(item.text);
                } catch {
                    return item;
                }

                return {
                    ...item,
                    text: JSON.stringify(await decryptResult(parsed, keys)),
                };
            }),
        );
    }

    return out;
}

const teamArg = (args: Args): string | null =>
    typeof args.team === 'string' && args.team !== '' ? args.team : null;

const withTeam = (args: Args, extra: Args): Args =>
    teamArg(args) === null ? extra : { team: args.team, ...extra };

function shortName(args: Args, required: boolean): string | null {
    const value = args[SHORT_NAME_ARG];

    if (value === undefined || value === null) {
        if (required) {
            throw new BridgeError(
                'Dieses Team verschlüsselt Ende-zu-Ende: Gib zusätzlich „short_name“ an – einen Kurznamen, den der PatchMetric-Server im Klartext sieht (für Alarme, Exporte, Audit-Log). Er sollte den echten Namen nicht verraten, z. B. „Server 3“ oder „Kunde A – Web“.',
            );
        }

        return null;
    }

    if (
        typeof value !== 'string' ||
        value.trim() === '' ||
        [...value.trim()].length > MAX_NAME_LENGTH
    ) {
        throw new BridgeError(
            '„short_name“ muss ein Text mit 1 bis 255 Zeichen sein.',
        );
    }

    return value.trim();
}

function secretInput(args: Args, current: SecretInput): SecretInput {
    const list = (field: 'addresses' | 'ports'): string[] => {
        if (!(field in args)) {
            return current[field];
        }

        if (args[field] === null) {
            return [];
        }

        const value = stringList(args[field]);

        if (value === null) {
            throw new BridgeError(
                `„${field}“ muss eine Liste von Texten sein.`,
            );
        }

        return value;
    };

    if ('name' in args && typeof args.name !== 'string') {
        throw new BridgeError('„name“ muss ein Text sein.');
    }

    if (
        'notes' in args &&
        args.notes !== null &&
        typeof args.notes !== 'string'
    ) {
        throw new BridgeError('„notes“ muss ein Text sein.');
    }

    return {
        name: 'name' in args ? (args.name as string) : current.name,
        notes:
            'notes' in args
                ? ((args.notes as string | null) ?? null)
                : current.notes,
        addresses: list('addresses'),
        ports: list('ports'),
    };
}

/** Arguments without the bridge-only and secret fields. */
function remoteBase(args: Args): Args {
    const rest: Args = { ...args };

    for (const key of [SHORT_NAME_ARG, ...REMOTE_ONLY_ARGS, ...SECRET_FIELDS]) {
        delete rest[key];
    }

    return rest;
}

export class ToolBridge {
    constructor(
        private readonly remote: Remote,
        private readonly keys: BridgeKeys,
    ) {}

    private get zkSupported(): boolean {
        return this.remote.hasTool(KEYRING_TOOL);
    }

    async call(
        name: string,
        rawArgs: Args | undefined,
    ): Promise<CallToolResult> {
        const args: Args = { ...(rawArgs ?? {}) };

        if (name === KEYRING_TOOL) {
            return errorResult('Dieses Werkzeug nutzt nur die Bridge selbst.');
        }

        try {
            const result = await this.dispatch(name, args);

            if (!this.zkSupported) {
                return needsLocalBridge(result)
                    ? {
                          ...result,
                          content: [
                              ...(result.content ?? []),
                              { type: 'text', text: LOCAL_BRIDGE_HINT },
                          ],
                      }
                    : result;
            }

            return await decryptToolResult(result, this.keys);
        } catch (error) {
            if (error instanceof BridgeError) {
                return errorResult(error.message);
            }

            throw error;
        }
    }

    private async dispatch(name: string, args: Args): Promise<CallToolResult> {
        const isWrite = WRITE_TOOLS.includes(name);
        const isSearch =
            name === LIST_ASSETS_TOOL &&
            typeof args.query === 'string' &&
            args.query.trim() !== '';

        if (!this.zkSupported || (!isWrite && !isSearch)) {
            return this.remote.callTool(
                name,
                isWrite ? withoutShortName(args) : args,
            );
        }

        const team = await this.keys.forTeam(teamArg(args));

        if (!team?.enabled) {
            return this.remote.callTool(
                name,
                isWrite ? withoutShortName(args) : args,
            );
        }

        if (isSearch) {
            return this.searchAssets(args);
        }

        const remoteArgs = await this.encryptArgs(name, args, team);
        const result = await this.remote.callTool(name, remoteArgs);

        if (result.isError) {
            // e.g. a key rotation meanwhile: fetch the keyring again next time.
            this.keys.invalidate();
        }

        return result;
    }

    private async encryptArgs(
        name: string,
        args: Args,
        team: TeamKeys,
    ): Promise<Args> {
        const secretGiven = SECRET_FIELDS.some((field) => field in args);
        const remoteArgs = remoteBase(args);

        if (name === 'create_asset') {
            if (typeof args.name !== 'string') {
                throw new BridgeError('Gib „name“ an (den echten Namen).');
            }

            const short = shortName(args, true) as string;
            const uuid = randomUUID();

            return {
                ...remoteArgs,
                name: short,
                uuid,
                zk_payload: await encryptSecret(
                    secretInput(args, {
                        name: '',
                        notes: null,
                        addresses: [],
                        ports: [],
                    }),
                    team,
                    uuid,
                ),
            };
        }

        if (name === 'create_device') {
            const short = shortName(args, false);

            if (args.name === undefined || args.name === null) {
                return short === null
                    ? remoteArgs
                    : { ...remoteArgs, name: short };
            }

            const uuid = randomUUID();

            return {
                ...remoteArgs,
                ...(short === null ? {} : { name: short }),
                uuid,
                zk_payload: await encryptSecret(
                    secretInput(
                        { name: args.name },
                        { name: '', notes: null, addresses: [], ports: [] },
                    ),
                    team,
                    uuid,
                ),
            };
        }

        // update_asset / update_device
        const short = shortName(args, false);
        const out: Args =
            short === null ? remoteArgs : { ...remoteArgs, name: short };

        if (!secretGiven) {
            return out;
        }

        if (
            name === 'update_device' &&
            (!('name' in args) ||
                ['notes', 'addresses', 'ports'].some((f) => f in args))
        ) {
            throw new BridgeError(
                'Bei Geräten lässt sich nur der Name ändern (keine Notizen, Adressen oder Ports).',
            );
        }

        const asset = await this.currentAsset(args);
        const isDevice = typeof asset.device_platform === 'string';

        if (name === 'update_asset' && isDevice) {
            throw new BridgeError(
                'Das ist ein Gerät. Den Namen ändert update_device.',
            );
        }

        if (typeof asset.uuid !== 'string') {
            throw new BridgeError(
                'Die Antwort des Servers enthält keine uuid für dieses Asset.',
            );
        }

        const input = secretInput(
            args,
            isDevice
                ? { name: '', notes: null, addresses: [], ports: [] }
                : await this.currentSecret(asset),
        );

        return {
            ...out,
            zk_payload: await encryptSecret(input, team, asset.uuid),
        };
    }

    private async currentAsset(args: Args): Promise<Record<string, unknown>> {
        const result = await this.remote.callTool(
            READ_ASSET_TOOL,
            withTeam(args, { asset_id: args.asset_id }),
        );

        if (result.isError) {
            const text = result.content?.find((c) => c.type === 'text');

            throw new BridgeError(
                text && text.type === 'text'
                    ? text.text
                    : 'Das Asset ließ sich nicht laden.',
            );
        }

        const asset = assetOf(structuredOf(result));

        if (!asset) {
            throw new BridgeError('Das Asset ließ sich nicht laden.');
        }

        return asset;
    }

    /** Current plaintext, so a partial update keeps the other fields. */
    private async currentSecret(
        asset: Record<string, unknown>,
    ): Promise<SecretInput> {
        let secret: SecretInput | null;

        try {
            secret = await assetSecretOf(asset, this.keys);
        } catch {
            throw new BridgeError(
                'Die bisherigen Daten des Assets ließen sich nicht entschlüsseln – ändere es lieber im Browser, damit nichts verloren geht.',
            );
        }

        if (secret) {
            return secret;
        }

        return {
            name: typeof asset.name === 'string' ? asset.name : '',
            notes: null,
            addresses: stringList(asset.addresses) ?? [],
            ports: stringList(asset.ports) ?? [],
        };
    }

    /**
     * list_assets with a search text in an encrypted team: the server
     * cannot search names or addresses, so the bridge fetches the list,
     * decrypts it and filters here.
     */
    private async searchAssets(args: Args): Promise<CallToolResult> {
        const query = (args.query as string).trim().toLowerCase();
        const limit = Math.min(
            200,
            Math.max(
                1,
                typeof args.limit === 'number' ? Math.trunc(args.limit) : 50,
            ),
        );
        const page = Math.max(
            1,
            typeof args.page === 'number' ? Math.trunc(args.page) : 1,
        );
        const base: Args = { ...args };
        delete base.query;
        delete base.limit;
        delete base.page;

        const collected: unknown[] = [];
        let team: unknown = args.team;
        let complete = false;

        for (let p = 1; p <= SEARCH_MAX_PAGES; p++) {
            const result = await this.remote.callTool(LIST_ASSETS_TOOL, {
                ...base,
                limit: SEARCH_PAGE_SIZE,
                page: p,
            });

            if (result.isError) {
                return result;
            }

            const data = structuredOf(result);

            if (!isObject(data) || !Array.isArray(data.assets)) {
                return result;
            }

            team = data.team ?? team;
            collected.push(...data.assets);

            if (
                data.assets.length === 0 ||
                (typeof data.total === 'number' &&
                    collected.length >= data.total)
            ) {
                complete = true;
                break;
            }
        }

        const decrypted = (await decryptResult(
            { team, assets: collected },
            this.keys,
        )) as { assets: Record<string, unknown>[] };
        const matches = decrypted.assets.filter((asset) =>
            [
                asset.name,
                asset.short_name,
                ...(stringList(asset.addresses) ?? []),
            ]
                .filter((v): v is string => typeof v === 'string')
                .some((v) => v.toLowerCase().includes(query)),
        );
        const data = {
            team,
            total: matches.length,
            page,
            limit,
            assets: matches.slice((page - 1) * limit, page * limit),
            search: complete
                ? 'Lokal in der Bridge gesucht (Name, Kurzname, Adressen).'
                : `Lokal in der Bridge gesucht, nur in den ersten ${SEARCH_PAGE_SIZE * SEARCH_MAX_PAGES} Assets.`,
        };

        // Already decrypted: the outer decrypt pass finds no zk blocks left.
        return {
            structuredContent: data,
            content: [{ type: 'text', text: JSON.stringify(data) }],
        };
    }
}

function withoutShortName(args: Args): Args {
    const rest = { ...args };
    delete rest[SHORT_NAME_ARG];

    return rest;
}
