import { spawn } from 'node:child_process';

/**
 * Opens a URL in the default browser and always prints it to stderr too
 * (stdout is the MCP channel), in case no browser can be started.
 */
export function openBrowser(url: string, label: string): void {
    if (!browsableUrl(url)) {
        // The authorization URL comes from the server's metadata: never hand
        // file:, custom schemes or plain http to the OS opener.
        process.stderr.write(
            `[patchmetric-mcp-bridge] ${label}: Adresse abgelehnt (nur https:// oder http://127.0.0.1).\n`,
        );

        return;
    }

    process.stderr.write(`[patchmetric-mcp-bridge] ${label}: ${url}\n`);

    if (process.env.PATCHMETRIC_NO_BROWSER === '1') {
        return;
    }

    const [command, args] =
        process.platform === 'darwin'
            ? ['open', [url]]
            : process.platform === 'win32'
              ? ['rundll32', ['url.dll,FileProtocolHandler', url]]
              : ['xdg-open', [url]];

    try {
        const child = spawn(command, args, {
            stdio: 'ignore',
            detached: true,
        });
        child.on('error', () => undefined);
        child.unref();
    } catch {
        // URL is printed above.
    }
}

/** https anywhere, plain http only on the loopback interface. */
export function browsableUrl(url: string): boolean {
    let parsed: URL;

    try {
        parsed = new URL(url);
    } catch {
        return false;
    }

    if (parsed.username !== '' || parsed.password !== '') {
        return false;
    }

    return (
        parsed.protocol === 'https:' ||
        (parsed.protocol === 'http:' &&
            ['127.0.0.1', 'localhost', '[::1]'].includes(parsed.hostname))
    );
}
