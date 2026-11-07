/**
 * Recovery key: 256 random bits shown to the user once, for printing or
 * saving. Text form: RFC 4648 base32 of key (32 bytes) + checksum (first 3
 * bytes of SHA-256(key)) = 35 bytes = 56 characters, in 14 groups of four
 * separated by "-". The checksum catches typos before a wrong key is tried.
 *
 * Decoding is lenient about what people do when typing a printed key:
 * lower case, spaces/dashes anywhere, and the digits 0/1/8 for the letters
 * O/I/B (the base32 alphabet has no 0, 1, 8 or 9).
 */
import type { Bytes } from './encoding';
import { bytesEqual, concatBytes, copyBytes, randomBytes } from './encoding';

const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export const RECOVERY_KEY_BYTES = 32;
const CHECKSUM_BYTES = 3;
const ENCODED_LENGTH = 56;
const GROUP = 4;

export class RecoveryKeyError extends Error {
    constructor(public readonly reason: 'format' | 'checksum') {
        super(
            reason === 'format'
                ? 'Recovery key has the wrong format'
                : 'Recovery key checksum mismatch',
        );
        this.name = 'RecoveryKeyError';
    }
}

export function generateRecoveryKey(): Bytes {
    return randomBytes(RECOVERY_KEY_BYTES);
}

async function checksum(key: Uint8Array): Promise<Bytes> {
    const digest = new Uint8Array(
        await crypto.subtle.digest('SHA-256', copyBytes(key)),
    );

    return digest.slice(0, CHECKSUM_BYTES);
}

function base32Encode(data: Uint8Array): string {
    let bits = 0;
    let value = 0;
    let out = '';

    for (const byte of data) {
        value = (value << 8) | byte;
        bits += 8;

        while (bits >= 5) {
            out += ALPHABET[(value >>> (bits - 5)) & 31];
            bits -= 5;
        }
    }

    if (bits > 0) {
        out += ALPHABET[(value << (5 - bits)) & 31];
    }

    return out;
}

function base32Decode(text: string): Bytes {
    let bits = 0;
    let value = 0;
    const out: number[] = [];

    for (const char of text) {
        const index = ALPHABET.indexOf(char);

        if (index < 0) {
            throw new RecoveryKeyError('format');
        }

        value = (value << 5) | index;
        bits += 5;

        if (bits >= 8) {
            out.push((value >>> (bits - 8)) & 255);
            bits -= 8;
        }
    }

    return new Uint8Array(out);
}

/** The printable form, e.g. "ABCD-EFGH-…" (14 groups of 4). */
export async function encodeRecoveryKey(key: Uint8Array): Promise<string> {
    if (key.length !== RECOVERY_KEY_BYTES) {
        throw new RecoveryKeyError('format');
    }

    const encoded = base32Encode(concatBytes(key, await checksum(key)));

    return encoded.match(new RegExp(`.{1,${GROUP}}`, 'g'))!.join('-');
}

/** Parses a typed/pasted recovery key; throws RecoveryKeyError. */
export async function decodeRecoveryKey(text: string): Promise<Bytes> {
    const normalized = text
        .toUpperCase()
        .replace(/[\s-]/g, '')
        .replace(/0/g, 'O')
        .replace(/1/g, 'I')
        .replace(/8/g, 'B');

    if (normalized.length !== ENCODED_LENGTH) {
        throw new RecoveryKeyError('format');
    }

    const data = base32Decode(normalized);

    if (data.length !== RECOVERY_KEY_BYTES + CHECKSUM_BYTES) {
        throw new RecoveryKeyError('format');
    }

    const key = data.slice(0, RECOVERY_KEY_BYTES);

    if (!bytesEqual(data.slice(RECOVERY_KEY_BYTES), await checksum(key))) {
        throw new RecoveryKeyError('checksum');
    }

    return key;
}
