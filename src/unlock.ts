/**
 * Where the passphrase or recovery key comes from. stdio is the MCP channel
 * and Claude Desktop/Cursor start the bridge without a terminal, so there
 * is no prompt on stdin or /dev/tty. Instead:
 *
 * 1. PATCHMETRIC_ZK_PASSPHRASE or PATCHMETRIC_ZK_RECOVERY_KEY (read once at
 *    start and removed from the environment), or
 * 2. a local unlock page: the bridge opens http://127.0.0.1:<random port>/
 *    unlock/<random token> in the browser; the secret goes from the browser
 *    straight to this process and never to the AI client or the server.
 *
 * Nothing is cached on disk; the opened key lives in memory until the
 * bridge exits.
 */
import { randomBytes, timingSafeEqual } from 'node:crypto';
import { openBrowser } from './browser';
import { BridgeError } from './keys';
import type { Unlocker } from './keys';
import { escapeHtml, page, readForm, startLoopback } from './loopback';
import type { UnlockSecret } from './zk';

export type EnvSecret = UnlockSecret | null;

const UNLOCK_TIMEOUT_MS = 5 * 60 * 1000;

/** Reads the secret from the environment once and removes it there. */
export function takeSecretFromEnv(
    env: NodeJS.ProcessEnv = process.env,
): EnvSecret {
    const passphrase = env.PATCHMETRIC_ZK_PASSPHRASE;
    const recoveryKey = env.PATCHMETRIC_ZK_RECOVERY_KEY;
    delete env.PATCHMETRIC_ZK_PASSPHRASE;
    delete env.PATCHMETRIC_ZK_RECOVERY_KEY;

    if (passphrase) {
        return { method: 'passphrase', passphrase };
    }

    if (recoveryKey) {
        return { method: 'recovery', recoveryKey };
    }

    return null;
}

export function createUnlocker(
    envSecret: EnvSecret,
    browser: Unlocker = browserUnlocker(),
): Unlocker {
    let secret = envSecret;

    return async (request) => {
        if (secret === null) {
            return browser(request);
        }

        const error = await request.verify(secret);
        // One try: a wrong secret in the config is not retried forever.
        secret = null;

        if (error !== null) {
            throw new BridgeError(
                `${error} (aus PATCHMETRIC_ZK_PASSPHRASE bzw. PATCHMETRIC_ZK_RECOVERY_KEY). Korrigiere den Wert in der MCP-Konfiguration und starte den Client neu.`,
            );
        }
    };
}

function unlockForm(
    token: string,
    fingerprint: string,
    methods: ('passphrase' | 'recovery')[],
    error: string | null,
): string {
    const options = methods
        .map(
            (m) =>
                `<option value="${m}">${m === 'passphrase' ? 'Passphrase' : 'Wiederherstellungsschlüssel'}</option>`,
        )
        .join('');

    return page(
        'PatchMetric entsperren',
        `<p>Die lokale PatchMetric-Bridge braucht deinen Schlüssel, um die verschlüsselten Inventardaten auf diesem Rechner zu entschlüsseln. Die Eingabe geht nur an die Bridge auf diesem Rechner – nicht an PatchMetric und nicht an den KI-Client – und wird nicht gespeichert.</p>
<p class="muted">Fingerabdruck deines Schlüssels (vergleiche ihn mit Einstellungen → Sicherheit):<br><code>${escapeHtml(fingerprint)}</code></p>
${error ? `<p class="error">${escapeHtml(error)}</p>` : ''}
<form method="post" action="/unlock/${token}" autocomplete="off">
<input type="hidden" name="token" value="${token}">
<label>Methode<select name="method">${options}</select></label>
<label>Passphrase oder Wiederherstellungsschlüssel<input type="password" name="secret" required autofocus></label>
<button type="submit">Entsperren</button>
</form>`,
    );
}

const sameToken = (a: string, b: string): boolean =>
    a.length === b.length && timingSafeEqual(Buffer.from(a), Buffer.from(b));

export function browserUnlocker(
    open: (url: string) => void = (url) =>
        openBrowser(url, 'PatchMetric-Schlüssel im Browser entsperren'),
    timeoutMs = UNLOCK_TIMEOUT_MS,
): Unlocker {
    return async ({ fingerprint, methods, verify }) => {
        const token = randomBytes(32).toString('base64url');
        let done!: () => void;
        let fail!: (error: Error) => void;
        const finished = new Promise<void>((resolve, reject) => {
            done = resolve;
            fail = reject;
        });
        const html = (body: string) => ({
            status: 200,
            headers: { 'Content-Type': 'text/html; charset=utf-8' },
            body,
        });

        const loopback = await startLoopback(async (req, res, url) => {
            if (url.pathname !== `/unlock/${token}`) {
                res.writeHead(404).end();

                return;
            }

            let reply = html(unlockForm(token, fingerprint, methods, null));

            if (req.method === 'POST') {
                const form = await readForm(req);
                const method = form.get('method');
                const value = form.get('secret') ?? '';

                if (!sameToken(form.get('token') ?? '', token)) {
                    res.writeHead(403).end();

                    return;
                }

                const secret: UnlockSecret | null =
                    method === 'passphrase' && methods.includes('passphrase')
                        ? { method, passphrase: value }
                        : method === 'recovery' && methods.includes('recovery')
                          ? { method, recoveryKey: value }
                          : null;
                const error =
                    secret === null
                        ? 'Unbekannte Methode.'
                        : await verify(secret);

                if (error === null) {
                    reply = html(
                        page(
                            'Entsperrt',
                            '<p>Die Bridge ist entsperrt. Du kannst dieses Fenster schließen und zum KI-Client zurückkehren.</p>',
                        ),
                    );
                    res.writeHead(reply.status, reply.headers).end(reply.body);
                    done();

                    return;
                }

                reply = html(unlockForm(token, fingerprint, methods, error));
            } else if (req.method !== 'GET') {
                res.writeHead(405).end();

                return;
            }

            res.writeHead(reply.status, reply.headers).end(reply.body);
        });

        const timer = setTimeout(
            () =>
                fail(
                    new BridgeError(
                        'Der Schlüssel wurde nicht entsperrt (Zeit abgelaufen). Rufe das Werkzeug erneut auf, um das Entsperren im Browser noch einmal zu starten.',
                    ),
                ),
            timeoutMs,
        );

        try {
            open(`${loopback.origin}/unlock/${token}`);
            await finished;
        } finally {
            clearTimeout(timer);
            await loopback.close();
        }
    };
}
