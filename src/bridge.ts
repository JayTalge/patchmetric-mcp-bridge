/**
 * The bridge: a local stdio MCP server that mirrors the remote PatchMetric
 * MCP server (tools and prompts) and runs every tool call through the
 * ToolBridge (encrypt arguments, decrypt results).
 */
import { UnauthorizedError } from '@modelcontextprotocol/sdk/client/auth.js';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import type { Transport } from '@modelcontextprotocol/sdk/shared/transport.js';
import type { CallToolResult, Tool } from '@modelcontextprotocol/sdk/types.js';
import {
    CallToolRequestSchema,
    GetPromptRequestSchema,
    ListPromptsRequestSchema,
    ListToolsRequestSchema,
} from '@modelcontextprotocol/sdk/types.js';
import { KEYRING_TOOL, LOCAL_BRIDGE_HINT, parseKeyring } from './contract';
import type { Unlocker } from './keys';
import { BridgeError, KeyStore } from './keys';
import type { Args, Remote } from './tools';
import { bridgeTools, ToolBridge } from './tools';

export const VERSION = '0.1.0';

export const BRIDGE_INSTRUCTIONS =
    'Diese Verbindung läuft über die lokale PatchMetric-Bridge. In Teams mit Ende-zu-Ende-Verschlüsselung entschlüsselt sie Namen, Notizen, Adressen und Ports der Assets auf diesem Rechner und verschlüsselt sie beim Schreiben wieder; PatchMetric selbst sieht nur den Kurznamen („short_name“). Beim Anlegen eines Assets in so einem Team gib deshalb zusätzlich „short_name“ an. Muss der Schlüssel erst entsperrt werden, öffnet sich ein Browserfenster; sag dem Nutzer dann, dass er dort seine Passphrase eingeben soll, und rufe das Werkzeug danach erneut auf.';

const FALLBACK_INSTRUCTIONS =
    'PatchMetric gleicht die Software-Inventare von Teams mit Schwachstellendatenbanken ab. Starte mit get_context.';

/**
 * Connection to the remote server. `connect` builds a fresh transport (and
 * may log in interactively when `login` is set).
 */
export class RemoteConnection implements Remote {
    private client: Client | null = null;
    private tools: Tool[] = [];
    private connecting: Promise<void> | null = null;

    constructor(
        private readonly makeTransport: () => Transport,
        private readonly login: (() => Promise<void>) | null,
    ) {}

    ready(): Promise<void> {
        if (this.client) {
            return Promise.resolve();
        }

        this.connecting ??= this.connect().finally(
            () => (this.connecting = null),
        );

        return this.connecting;
    }

    private async connect(): Promise<void> {
        try {
            await this.open();
        } catch (error) {
            if (!(error instanceof UnauthorizedError) || !this.login) {
                throw error;
            }

            await this.login();
            await this.open();
        }
    }

    private async open(): Promise<void> {
        const client = new Client(
            { name: 'patchmetric-mcp-bridge', version: VERSION },
            { capabilities: {} },
        );
        await client.connect(this.makeTransport());

        const tools: Tool[] = [];
        let cursor: string | undefined;

        do {
            const page = await client.listTools(cursor ? { cursor } : {});
            tools.push(...page.tools);
            cursor = page.nextCursor;
        } while (cursor);

        this.tools = tools;
        this.client = client;
    }

    get instructions(): string | undefined {
        return this.client?.getInstructions();
    }

    get hasPrompts(): boolean {
        return this.client?.getServerCapabilities()?.prompts !== undefined;
    }

    async listTools(): Promise<Tool[]> {
        await this.ready();

        return this.tools;
    }

    hasTool(name: string): boolean {
        return this.tools.some((tool) => tool.name === name);
    }

    async callTool(name: string, args: Args): Promise<CallToolResult> {
        await this.ready();

        try {
            return (await this.client!.callTool({
                name,
                arguments: args,
            })) as CallToolResult;
        } catch (error) {
            if (!(error instanceof UnauthorizedError) || !this.login) {
                throw error;
            }

            // Refresh token gone or revoked: log in again, retry once.
            await this.close();
            await this.ready();

            return (await this.client!.callTool({
                name,
                arguments: args,
            })) as CallToolResult;
        }
    }

    async withClient<T>(action: (client: Client) => Promise<T>): Promise<T> {
        await this.ready();

        return action(this.client!);
    }

    async close(): Promise<void> {
        const client = this.client;
        this.client = null;
        await client?.close().catch(() => undefined);
    }
}

export function createKeyStore(remote: Remote, unlocker: Unlocker): KeyStore {
    return new KeyStore(async (team) => {
        if (!remote.hasTool(KEYRING_TOOL)) {
            return null;
        }

        let result: CallToolResult;

        try {
            result = await remote.callTool(
                KEYRING_TOOL,
                team === null ? {} : { team },
            );
        } catch (error) {
            // Listed at connect, gone now: the "Lokale MCP-Brücke" opt-in
            // of this connection was turned off meanwhile. The server
            // answers "Tool [get_zk_keyring] not found." (HTTP 400, so the
            // transport may wrap it in a StreamableHTTPError).
            if (
                error instanceof Error &&
                error.message.includes(KEYRING_TOOL) &&
                /not found/i.test(error.message)
            ) {
                throw new BridgeError(LOCAL_BRIDGE_HINT);
            }

            throw error;
        }

        if (result.isError) {
            // The server's own (German) reason, e.g. a rate limit.
            const text = result.content?.find((c) => c.type === 'text');

            throw new BridgeError(
                text && text.type === 'text' && text.text !== ''
                    ? text.text
                    : LOCAL_BRIDGE_HINT,
            );
        }

        return parseKeyring(
            result.structuredContent ??
                (() => {
                    const text = result.content?.find((c) => c.type === 'text');

                    try {
                        return text && text.type === 'text'
                            ? (JSON.parse(text.text) as unknown)
                            : null;
                    } catch {
                        return null;
                    }
                })(),
        );
    }, unlocker);
}

/** The local MCP server in front of a remote connection. */
export function createBridgeServer(
    remote: RemoteConnection,
    unlocker: Unlocker,
): { server: Server; keys: KeyStore } {
    const keys = createKeyStore(remote, unlocker);
    const tools = new ToolBridge(remote, keys);
    const remoteInstructions = remote.instructions;
    const server = new Server(
        { name: 'patchmetric', version: VERSION },
        {
            capabilities: { tools: {}, prompts: {} },
            instructions: `${remoteInstructions ?? FALLBACK_INSTRUCTIONS}\n\n${BRIDGE_INSTRUCTIONS}`,
        },
    );

    server.setRequestHandler(ListToolsRequestSchema, async () => ({
        tools: bridgeTools(await remote.listTools()),
    }));

    server.setRequestHandler(CallToolRequestSchema, async (request) =>
        tools.call(request.params.name, request.params.arguments),
    );

    server.setRequestHandler(ListPromptsRequestSchema, async (request) => {
        await remote.ready();

        if (!remote.hasPrompts) {
            return { prompts: [] };
        }

        return remote.withClient((client) =>
            client.listPrompts(request.params),
        );
    });

    server.setRequestHandler(GetPromptRequestSchema, async (request) =>
        remote.withClient((client) => client.getPrompt(request.params)),
    );

    return { server, keys };
}
