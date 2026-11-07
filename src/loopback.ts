/**
 * Short-lived HTTP server on 127.0.0.1 with a random port, for the OAuth
 * redirect and the local unlock page. Only answers requests whose Host
 * header is exactly 127.0.0.1:<port> (no DNS rebinding) and, for POSTs, no
 * foreign Origin (no cross-site form posts).
 */
import type { IncomingMessage, ServerResponse } from 'node:http';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';

export type Loopback = {
    origin: string;
    close: () => Promise<void>;
};

export type Handler = (
    req: IncomingMessage,
    res: ServerResponse,
    url: URL,
) => void | Promise<void>;

export async function startLoopback(handler: Handler): Promise<Loopback> {
    let origin = '';
    const server = createServer((req, res) => {
        const host = `127.0.0.1:${(server.address() as AddressInfo).port}`;

        res.setHeader('Cache-Control', 'no-store');
        res.setHeader('X-Frame-Options', 'DENY');
        res.setHeader('Referrer-Policy', 'no-referrer');
        res.setHeader(
            'Content-Security-Policy',
            "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'",
        );

        if (
            req.headers.host !== host ||
            (req.method === 'POST' &&
                req.headers.origin !== undefined &&
                req.headers.origin !== origin)
        ) {
            res.writeHead(403).end();

            return;
        }

        Promise.resolve(
            handler(req, res, new URL(req.url ?? '/', origin)),
        ).catch(() => {
            if (!res.headersSent) {
                res.writeHead(500).end();
            }
        });
    });

    await new Promise<void>((resolve, reject) => {
        server.once('error', reject);
        server.listen(0, '127.0.0.1', () => resolve());
    });
    origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

    return {
        origin,
        close: () =>
            new Promise<void>((resolve) => {
                server.closeAllConnections();
                server.close(() => resolve());
            }),
    };
}

export async function readForm(
    req: IncomingMessage,
    maxBytes = 16 * 1024,
): Promise<URLSearchParams> {
    const chunks: Buffer[] = [];
    let size = 0;

    for await (const chunk of req) {
        size += (chunk as Buffer).length;

        if (size > maxBytes) {
            throw new Error('Request too large');
        }

        chunks.push(chunk as Buffer);
    }

    return new URLSearchParams(Buffer.concat(chunks).toString('utf8'));
}

export function escapeHtml(text: string): string {
    return text.replace(
        /[&<>"']/g,
        (c) =>
            ({
                '&': '&amp;',
                '<': '&lt;',
                '>': '&gt;',
                '"': '&quot;',
                "'": '&#39;',
            })[c] as string,
    );
}

export function page(title: string, body: string): string {
    return `<!doctype html><html lang="de"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>${escapeHtml(title)}</title><style>
body{font-family:system-ui,sans-serif;max-width:32rem;margin:3rem auto;padding:0 1rem;line-height:1.5;color:#111;background:#fff}
@media (prefers-color-scheme:dark){body{color:#eee;background:#111}input,select{background:#222;color:#eee}}
input,select,button{font:inherit;padding:.5rem;width:100%;box-sizing:border-box;margin:.25rem 0 1rem}
button{cursor:pointer}.error{color:#c00}.muted{opacity:.7;font-size:.9em}code{word-break:break-all}
</style></head><body><h1>${escapeHtml(title)}</h1>${body}</body></html>`;
}
