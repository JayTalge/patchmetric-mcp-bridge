/**
 * Encrypted asset fields of zero-knowledge teams (stage 2). Name, notes,
 * addresses and ports travel as one ciphertext (assets.zk_payload), AAD
 * bound to team, asset uuid and the field "inventory". Tags stay readable by
 * the server (alert rules filter by them).
 *
 * The server cannot validate encrypted values, so the browser normalises
 * and checks addresses and ports here exactly like App\Rules\HostAddress
 * and App\Rules\ServicePort before encrypting.
 */
import { decryptField, encryptField, ZkCryptoError } from './crypto';

export type AssetSecret = {
    name: string;
    notes: string | null;
    addresses: string[];
    ports: string[];
};

export const ASSET_RECORD_TYPE = 'asset';
export const ASSET_FIELD = 'inventory';
const PAYLOAD_VERSION = 1;

export const MAX_NAME_LENGTH = 255;
export const MAX_NOTES_LENGTH = 5000;
export const MAX_ADDRESSES = 20;
export const MAX_PORTS = 50;

export async function encryptAssetSecret(
    secret: AssetSecret,
    teamKey: CryptoKey,
    keyVersion: number,
    ctx: { teamId: number; uuid: string },
): Promise<string> {
    return encryptField(
        JSON.stringify({ v: PAYLOAD_VERSION, ...secret }),
        teamKey,
        keyVersion,
        {
            teamId: ctx.teamId,
            recordType: ASSET_RECORD_TYPE,
            recordId: ctx.uuid,
            field: ASSET_FIELD,
        },
    );
}

export async function decryptAssetSecret(
    payload: string,
    keyFor: (keyVersion: number) => CryptoKey | null | undefined,
    ctx: { teamId: number; uuid: string },
): Promise<AssetSecret> {
    const json = await decryptField(payload, keyFor, {
        teamId: ctx.teamId,
        recordType: ASSET_RECORD_TYPE,
        recordId: ctx.uuid,
        field: ASSET_FIELD,
    });

    let data: unknown;

    try {
        data = JSON.parse(json);
    } catch {
        throw new ZkCryptoError('format');
    }

    const isStrings = (value: unknown): value is string[] =>
        Array.isArray(value) && value.every((v) => typeof v === 'string');

    if (
        typeof data !== 'object' ||
        data === null ||
        !('v' in data) ||
        data.v !== PAYLOAD_VERSION ||
        !('name' in data) ||
        typeof data.name !== 'string'
    ) {
        throw new ZkCryptoError('format');
    }

    const record = data as Record<string, unknown>;

    return {
        name: data.name,
        notes: typeof record.notes === 'string' ? record.notes : null,
        addresses: isStrings(record.addresses) ? record.addresses : [],
        ports: isStrings(record.ports) ? record.ports : [],
    };
}

// ---------------------------------------------------------------------------
// Address and port rules (mirror of App\Rules\HostAddress / ServicePort)
// ---------------------------------------------------------------------------

const IPV4 =
    /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;

function ipv6Canonical(value: string): string | null {
    if (!value.includes(':') || /[^0-9a-f:.]/i.test(value)) {
        return null;
    }

    try {
        const host = new URL(`http://[${value}]/`).hostname;

        return host.slice(1, -1);
    } catch {
        return null;
    }
}

function isDomain(value: string): boolean {
    let ascii = value;

    if (/[^\x20-\x7E]/.test(value)) {
        try {
            ascii = new URL(`http://${value}/`).hostname;
        } catch {
            return false;
        }
    }

    if (ascii.length > 253) {
        return false;
    }

    const labels = ascii.toLowerCase().split('.');

    if (labels.length < 2) {
        return false;
    }

    if (
        !labels.every((label) =>
            /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label),
        )
    ) {
        return false;
    }

    // A numeric TLD is a malformed IP (e.g. 300.1.1.1), not a domain.
    return /^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/.test(
        labels[labels.length - 1],
    );
}

export function normalizeAddress(value: string): string {
    const lower = value.trim().toLowerCase();
    const ipv6 = ipv6Canonical(lower);

    if (ipv6 !== null) {
        return ipv6;
    }

    return lower.endsWith('.') ? lower.slice(0, -1) : lower;
}

export function isValidAddress(value: string): boolean {
    if (value === '' || /\s/.test(value)) {
        return false;
    }

    return IPV4.test(value) || ipv6Canonical(value) !== null || isDomain(value);
}

const PORT_PATTERN = /^(\d{1,5})(?:\s*\/\s*(tcp|udp))?(?:\s+(.+))?$/i;
const PORT_LABEL = /^[\p{L}\p{N}][\p{L}\p{N} ._+\-()]*$/u;
const MAX_PORT_LABEL = 40;

export function normalizePort(value: string): string | null {
    const match = PORT_PATTERN.exec(value.replace(/\s+/gu, ' ').trim());

    if (!match) {
        return null;
    }

    const port = Number(match[1]);

    if (port < 1 || port > 65535) {
        return null;
    }

    const label = (match[3] ?? '').trim();

    if (
        label !== '' &&
        ([...label].length > MAX_PORT_LABEL || !PORT_LABEL.test(label))
    ) {
        return null;
    }

    const protocol = match[2]?.toLowerCase() === 'udp' ? 'udp' : 'tcp';

    return `${port}/${protocol}${label === '' ? '' : ` ${label}`}`;
}

export type SecretErrors = Partial<
    Record<'name' | 'notes' | 'addresses' | 'ports', string>
>;

/**
 * Normalises the form input and reports what the server would reject.
 * Error values are i18n keys.
 */
export function prepareAssetSecret(input: {
    name: string;
    notes: string;
    addresses: string[];
    ports: string[];
}): { secret: AssetSecret; errors: SecretErrors } {
    const errors: SecretErrors = {};
    const name = input.name.trim();
    const notes = input.notes.trim();
    const addresses = [
        ...new Set(
            input.addresses
                .map(normalizeAddress)
                .filter((address) => address !== ''),
        ),
    ];
    const ports: string[] = [];

    for (const raw of input.ports.map((p) => p.trim()).filter(Boolean)) {
        const port = normalizePort(raw);

        if (port === null) {
            errors.ports =
                'Enter a port (1–65535), optionally with /tcp or /udp and a short label, e.g. 443/tcp https.';
        } else if (!ports.includes(port)) {
            ports.push(port);
        }
    }

    if (name === '') {
        errors.name = 'Enter a name.';
    } else if ([...name].length > MAX_NAME_LENGTH) {
        errors.name = 'The name is too long.';
    }

    if ([...notes].length > MAX_NOTES_LENGTH) {
        errors.notes = 'The notes are too long.';
    }

    if (addresses.some((address) => !isValidAddress(address))) {
        errors.addresses =
            'Enter a domain or an IP address without protocol, port or path.';
    } else if (addresses.length > MAX_ADDRESSES) {
        errors.addresses = 'Too many addresses.';
    }

    if (ports.length > MAX_PORTS) {
        errors.ports = 'Too many ports.';
    }

    return {
        secret: { name, notes: notes === '' ? null : notes, addresses, ports },
        errors,
    };
}
