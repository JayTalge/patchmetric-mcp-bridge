/**
 * OAuth 2.1 against the PatchMetric MCP server: discovery, dynamic client
 * registration, authorization code + PKCE (S256) with a loopback redirect
 * on 127.0.0.1 and a random port (RFC 8252 §7.3; the server compares
 * loopback redirects without the port). Client data and tokens go to the
 * JsonStore (0600); the PKCE verifier and state stay in memory.
 */
import { randomBytes } from 'node:crypto';
import type {
    OAuthClientProvider,
    OAuthDiscoveryState,
} from '@modelcontextprotocol/sdk/client/auth.js';
import { auth } from '@modelcontextprotocol/sdk/client/auth.js';
import type {
    OAuthClientInformationMixed,
    OAuthClientMetadata,
    OAuthTokens,
} from '@modelcontextprotocol/sdk/shared/auth.js';
import { openBrowser } from './browser';
import type { JsonStore } from './config';
import { escapeHtml, page, startLoopback } from './loopback';

export type AuthData = {
    client: OAuthClientInformationMixed;
    tokens: OAuthTokens;
    discovery: OAuthDiscoveryState;
};

export const CLIENT_NAME = 'PatchMetric MCP-Bridge (lokal)';
const CALLBACK_PATH = '/callback';
/**
 * Registered once without a port: the server (league/oauth2-server)
 * matches loopback redirects on 127.0.0.1 regardless of the port, so every
 * login may use a fresh random port with the same client registration.
 */
export const REGISTERED_REDIRECT = `http://127.0.0.1${CALLBACK_PATH}`;
const LOGIN_TIMEOUT_MS = 5 * 60 * 1000;

export class BridgeOAuthProvider implements OAuthClientProvider {
    private verifier: string | null = null;
    private redirect: string;
    private expectedState: string | null = null;
    /** Called with the authorization URL during an interactive login. */
    onRedirect: ((url: URL) => void) | null = null;

    constructor(private readonly store: JsonStore<AuthData>) {
        // Until a login starts its loopback server (with its port).
        this.redirect = REGISTERED_REDIRECT;
    }

    setRedirectOrigin(origin: string): void {
        this.redirect = `${origin}${CALLBACK_PATH}`;
    }

    get redirectUrl(): string {
        return this.redirect;
    }

    get clientMetadata(): OAuthClientMetadata {
        return {
            client_name: CLIENT_NAME,
            redirect_uris: [REGISTERED_REDIRECT],
            grant_types: ['authorization_code', 'refresh_token'],
            response_types: ['code'],
            token_endpoint_auth_method: 'none',
        };
    }

    state(): string {
        this.expectedState = randomBytes(24).toString('base64url');

        return this.expectedState;
    }

    checkState(state: string | null): boolean {
        return this.expectedState !== null && state === this.expectedState;
    }

    async clientInformation(): Promise<
        OAuthClientInformationMixed | undefined
    > {
        return (await this.store.read()).client;
    }

    async saveClientInformation(
        client: OAuthClientInformationMixed,
    ): Promise<void> {
        await this.store.update({ client });
    }

    async tokens(): Promise<OAuthTokens | undefined> {
        return (await this.store.read()).tokens;
    }

    async saveTokens(tokens: OAuthTokens): Promise<void> {
        await this.store.update({ tokens });
    }

    async discoveryState(): Promise<OAuthDiscoveryState | undefined> {
        return (await this.store.read()).discovery;
    }

    async saveDiscoveryState(discovery: OAuthDiscoveryState): Promise<void> {
        await this.store.update({ discovery });
    }

    redirectToAuthorization(url: URL): void {
        // Outside login() the transport then fails with UnauthorizedError,
        // which RemoteConnection answers with an interactive login.
        this.onRedirect?.(url);
    }

    saveCodeVerifier(verifier: string): void {
        this.verifier = verifier;
    }

    codeVerifier(): string {
        if (this.verifier === null) {
            throw new Error('No PKCE verifier');
        }

        return this.verifier;
    }

    async invalidateCredentials(
        scope: 'all' | 'client' | 'tokens' | 'verifier' | 'discovery',
    ): Promise<void> {
        if (scope === 'verifier') {
            this.verifier = null;

            return;
        }

        const data = await this.store.read();

        if (scope === 'all') {
            await this.store.clear();

            return;
        }

        if (scope === 'client') {
            delete data.client;
            delete data.tokens;
        } else if (scope === 'tokens') {
            delete data.tokens;
        } else {
            delete data.discovery;
        }

        await this.store.write(data);
    }
}

/**
 * Interactive login: loopback server, browser to the consent page, code
 * back, token exchange. Resolves once tokens are stored.
 */
export async function login(
    provider: BridgeOAuthProvider,
    server: URL,
    fetchFn?: typeof fetch,
    open: (url: string) => void = (url) =>
        openBrowser(url, 'PatchMetric-Anmeldung im Browser bestätigen'),
): Promise<void> {
    let resolveCode!: (code: string) => void;
    let rejectCode!: (error: Error) => void;
    const codePromise = new Promise<string>((resolve, reject) => {
        resolveCode = resolve;
        rejectCode = reject;
    });
    // Rejections are read by the await below; never unhandled before that.
    codePromise.catch(() => undefined);

    const loopback = await startLoopback((req, res, url) => {
        if (req.method !== 'GET' || url.pathname !== CALLBACK_PATH) {
            res.writeHead(404).end();

            return;
        }

        const html = (title: string, text: string) =>
            res
                .writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' })
                .end(page(title, `<p>${escapeHtml(text)}</p>`));

        if (!provider.checkState(url.searchParams.get('state'))) {
            html(
                'Anmeldung fehlgeschlagen',
                'Ungültige Antwort (state). Starte die Anmeldung neu.',
            );

            return;
        }

        const code = url.searchParams.get('code');

        if (!code) {
            html(
                'Anmeldung abgebrochen',
                'Die Verbindung wurde nicht erlaubt. Du kannst dieses Fenster schließen.',
            );
            rejectCode(
                new Error(
                    `Anmeldung abgebrochen (${url.searchParams.get('error') ?? 'kein Code'}).`,
                ),
            );

            return;
        }

        html(
            'Angemeldet',
            'Die PatchMetric-Bridge ist verbunden. Du kannst dieses Fenster schließen.',
        );
        resolveCode(code);
    });

    const timer = setTimeout(
        () => rejectCode(new Error('Zeitüberschreitung bei der Anmeldung.')),
        LOGIN_TIMEOUT_MS,
    );

    try {
        provider.setRedirectOrigin(loopback.origin);
        provider.onRedirect = (url) => open(url.href);

        const first = await auth(provider, { serverUrl: server, fetchFn });

        if (first === 'AUTHORIZED') {
            return;
        }

        const code = await codePromise;
        await auth(provider, {
            serverUrl: server,
            authorizationCode: code,
            fetchFn,
        });
    } finally {
        clearTimeout(timer);
        provider.onRedirect = null;
        await loopback.close();
    }
}
