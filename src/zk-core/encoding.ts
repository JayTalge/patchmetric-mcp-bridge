/**
 * Byte helpers for the zero-knowledge module: base64 (standard, as stored on
 * the server), base64url (WebAuthn credential ids), UTF-8 and random bytes.
 * Everything here is pure and runs in the browser and in Node (Vitest).
 */

/** A byte array backed by a plain ArrayBuffer (what WebCrypto accepts). */
export type Bytes = Uint8Array<ArrayBuffer>;

const BASE64 = /^[A-Za-z0-9+/]*={0,2}$/;
const BASE64URL = /^[A-Za-z0-9_-]*$/;

export function randomBytes(length: number): Bytes {
    const out = new Uint8Array(length);
    crypto.getRandomValues(out);

    return out;
}

export function utf8(text: string): Bytes {
    return new TextEncoder().encode(text);
}

export function fromUtf8(data: Uint8Array): string {
    return new TextDecoder('utf-8', { fatal: true }).decode(data);
}

export function copyBytes(data: ArrayBuffer | Uint8Array): Bytes {
    const view = data instanceof Uint8Array ? data : new Uint8Array(data);
    const out = new Uint8Array(view.length);
    out.set(view);

    return out;
}

export function concatBytes(...parts: Uint8Array[]): Bytes {
    const out = new Uint8Array(parts.reduce((sum, p) => sum + p.length, 0));
    let offset = 0;

    for (const part of parts) {
        out.set(part, offset);
        offset += part.length;
    }

    return out;
}

/** Overwrites secret material that is no longer needed (best effort in JS). */
export function wipe(...buffers: (Uint8Array | null | undefined)[]): void {
    for (const buffer of buffers) {
        buffer?.fill(0);
    }
}

export function toBase64(data: Uint8Array): string {
    let binary = '';

    for (let i = 0; i < data.length; i += 0x8000) {
        binary += String.fromCharCode(...data.subarray(i, i + 0x8000));
    }

    return btoa(binary);
}

export function fromBase64(text: string): Bytes {
    if (text.length % 4 !== 0 || !BASE64.test(text)) {
        throw new TypeError('Invalid base64');
    }

    const binary = atob(text);
    const out = new Uint8Array(binary.length);

    for (let i = 0; i < binary.length; i++) {
        out[i] = binary.charCodeAt(i);
    }

    return out;
}

export function toBase64Url(data: Uint8Array): string {
    return toBase64(data)
        .replace(/\+/g, '-')
        .replace(/\//g, '_')
        .replace(/=+$/, '');
}

export function fromBase64Url(text: string): Bytes {
    if (!BASE64URL.test(text)) {
        throw new TypeError('Invalid base64url');
    }

    const padded = text.replace(/-/g, '+').replace(/_/g, '/');

    return fromBase64(padded + '='.repeat((4 - (padded.length % 4)) % 4));
}

export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
    if (a.length !== b.length) {
        return false;
    }

    let diff = 0;

    for (let i = 0; i < a.length; i++) {
        diff |= a[i] ^ b[i];
    }

    return diff === 0;
}
