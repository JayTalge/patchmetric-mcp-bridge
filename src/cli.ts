/**
 * patchmetric-mcp-bridge [serve|login|logout|status]
 *
 * serve (default): stdio MCP server for Claude Code / Claude Desktop /
 * Cursor. stdout carries MCP messages only; everything for humans goes to
 * stderr.
 */
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { createBridgeServer, RemoteConnection, VERSION } from './bridge';
import { configDir, JsonStore, serverUrl } from './config';
import type { AuthData } from './oauth';
import { BridgeOAuthProvider, login } from './oauth';
import { createUnlocker, takeSecretFromEnv } from './unlock';

const HELP = `PatchMetric MCP-Bridge ${VERSION}

Aufruf: patchmetric-mcp-bridge [Befehl]

  serve    (Standard) MCP-Server über stdio starten – so trägt man die Bridge im KI-Client ein
  login    Im Browser bei PatchMetric anmelden und die Verbindung erlauben
  logout   Gespeicherte Anmeldung auf diesem Rechner löschen
  status   Server-Adresse und Anmeldestatus anzeigen

Umgebungsvariablen:
  PATCHMETRIC_URL                Server (Standard https://patchmetric.de)
  PATCHMETRIC_ZK_PASSPHRASE      Passphrase zum Entsperren (sonst Abfrage im Browser)
  PATCHMETRIC_ZK_RECOVERY_KEY    oder der Wiederherstellungsschlüssel
  PATCHMETRIC_BRIDGE_CONFIG_DIR  Ablage der Anmeldung (Standard: Benutzer-Konfigurationsordner)
  PATCHMETRIC_NO_BROWSER=1       Links nur ausgeben, keinen Browser öffnen
`;

const log = (text: string) =>
    process.stderr.write(`[patchmetric-mcp-bridge] ${text}\n`);

async function main(argv: string[]): Promise<number> {
    const command = argv[0] ?? 'serve';

    if (command === '--help' || command === '-h' || command === 'help') {
        process.stderr.write(HELP);

        return 0;
    }

    if (command === '--version' || command === '-v') {
        process.stderr.write(`${VERSION}\n`);

        return 0;
    }

    const url = serverUrl();
    const store = new JsonStore<AuthData>(configDir(), url);
    const provider = new BridgeOAuthProvider(store);
    const remote = new RemoteConnection(
        () =>
            new StreamableHTTPClientTransport(url, { authProvider: provider }),
        () => login(provider, url),
    );

    switch (command) {
        case 'login': {
            await remote.ready();
            log(`Angemeldet bei ${url.origin}.`);
            await remote.close();

            return 0;
        }

        case 'logout':
            await store.clear();
            log(
                'Anmeldung auf diesem Rechner gelöscht. Die Verbindung selbst widerrufst du in PatchMetric unter Einstellungen → KI-Agenten.',
            );

            return 0;

        case 'status': {
            const data = await store.read();
            log(`Server: ${url.href}`);
            log(`Anmeldedaten: ${store.path}`);
            log(
                data.tokens
                    ? 'Angemeldet (Token gespeichert).'
                    : 'Nicht angemeldet.',
            );

            return 0;
        }

        case 'serve':
            break;

        default:
            process.stderr.write(HELP);

            return 2;
    }

    const unlocker = createUnlocker(takeSecretFromEnv());

    // With stored tokens, connect first so the instructions of the server
    // reach the client; without, start at once and log in on first use.
    if ((await store.read()).tokens) {
        await Promise.race([
            remote.ready().catch(() => undefined),
            new Promise((resolve) => setTimeout(resolve, 10_000)),
        ]);
    }

    const { server, keys } = createBridgeServer(remote, unlocker);
    const transport = new StdioServerTransport();

    const shutdown = async () => {
        keys.lock();
        await remote.close();
        process.exit(0);
    };

    process.stdin.on('close', () => void shutdown());
    process.on('SIGINT', () => void shutdown());
    process.on('SIGTERM', () => void shutdown());

    await server.connect(transport);
    log(`verbunden mit ${url.origin} (stdio)`);

    return -1;
}

main(process.argv.slice(2)).then(
    (code) => {
        if (code >= 0) {
            process.exit(code);
        }
    },
    (error: unknown) => {
        log(error instanceof Error ? error.message : 'Unbekannter Fehler');
        process.exit(1);
    },
);
