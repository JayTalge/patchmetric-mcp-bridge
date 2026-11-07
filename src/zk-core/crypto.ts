/**
 * Zero-knowledge crypto core (WebCrypto only, no third-party crypto).
 *
 * Keys:
 *  - user key pair: ECDH P-256. The public key (SPKI) is stored on the
 *    server; the private key (PKCS#8) only ever leaves the browser wrapped
 *    with AES-256-GCM under an "unlock key" (passphrase, passkey PRF or
 *    recovery key — one wrap per unlock method).
 *  - team key: AES-256-GCM, random, versioned (key_version). Wrapped per
 *    member with ephemeral-static ECDH + HKDF + AES-GCM.
 *  - field ciphertext: "zk1:<key_version>:<b64 iv>:<b64 ciphertext+tag>",
 *    AES-GCM under the team key with AAD binding team, record and field.
 *
 * Nothing in here talks to the server or logs anything.
 */
import type { Bytes } from './encoding';
import {
    copyBytes,
    fromBase64,
    fromUtf8,
    randomBytes,
    toBase64,
    utf8,
    wipe,
} from './encoding';

// ---------------------------------------------------------------------------
// Parameters (changing any of them needs a new version string)
// ---------------------------------------------------------------------------

/** PBKDF2-SHA-256 iterations for new passphrase wraps (OWASP 2023). */
export const PBKDF2_ITERATIONS = 600_000;
/** Lowest iteration count accepted when unwrapping. */
export const PBKDF2_MIN_ITERATIONS = 600_000;
export const PBKDF2_SALT_BYTES = 16;
export const GCM_IV_BYTES = 12;
export const PRF_SALT_BYTES = 32;
export const TEAM_KEY_BYTES = 32;
export const MIN_PASSPHRASE_LENGTH = 12;

const CURVE: EcKeyImportParams = { name: 'ECDH', namedCurve: 'P-256' };
const USER_KEY_AAD = 'patchmetric/user-key/v1';
const HKDF_PRF_INFO = 'patchmetric/unlock/prf/v1';
const HKDF_RECOVERY_INFO = 'patchmetric/unlock/recovery/v1';
const TEAM_KEY_INFO = 'patchmetric/team-key/v1';
export const FIELD_PREFIX = 'zk1';

export type UnlockMethod = 'passphrase' | 'passkey' | 'recovery';

export class ZkCryptoError extends Error {
    constructor(
        public readonly reason:
            | 'unwrap'
            | 'key_mismatch'
            | 'weak_parameters'
            | 'format'
            | 'missing_key'
            | 'untrusted',
        message?: string,
    ) {
        super(message ?? reason);
        this.name = 'ZkCryptoError';
    }
}

const subtle = (): SubtleCrypto => globalThis.crypto.subtle;

// ---------------------------------------------------------------------------
// Unlock keys (key-encryption keys for the private key)
// ---------------------------------------------------------------------------

/** PBKDF2-SHA-256(passphrase, 16-byte salt) → AES-256-GCM key. */
export async function deriveFromPassphrase(
    passphrase: string,
    salt: Uint8Array,
    iterations: number = PBKDF2_ITERATIONS,
): Promise<CryptoKey> {
    if (iterations < PBKDF2_MIN_ITERATIONS) {
        throw new ZkCryptoError('weak_parameters');
    }

    const material = await subtle().importKey(
        'raw',
        utf8(passphrase.normalize('NFKC')),
        'PBKDF2',
        false,
        ['deriveKey'],
    );

    return subtle().deriveKey(
        { name: 'PBKDF2', hash: 'SHA-256', salt: copyBytes(salt), iterations },
        material,
        { name: 'AES-GCM', length: 256 },
        false,
        ['encrypt', 'decrypt'],
    );
}

async function hkdfAesKey(
    ikm: Uint8Array,
    salt: Uint8Array,
    info: string,
): Promise<CryptoKey> {
    const material = await subtle().importKey(
        'raw',
        copyBytes(ikm),
        'HKDF',
        false,
        ['deriveKey'],
    );

    return subtle().deriveKey(
        {
            name: 'HKDF',
            hash: 'SHA-256',
            salt: copyBytes(salt),
            info: utf8(info),
        },
        material,
        { name: 'AES-GCM', length: 256 },
        false,
        ['encrypt', 'decrypt'],
    );
}

const userSalt = (userId: number): Bytes =>
    utf8(`patchmetric/unlock/v1|user:${userId}`);

/** HKDF-SHA-256(passkey PRF output) → AES-256-GCM key. */
export function deriveFromPrf(
    prfOutput: Uint8Array,
    userId: number,
): Promise<CryptoKey> {
    return hkdfAesKey(prfOutput, userSalt(userId), HKDF_PRF_INFO);
}

/** HKDF-SHA-256(256-bit recovery key) → AES-256-GCM key. */
export function deriveFromRecoveryKey(
    recoveryKey: Uint8Array,
    userId: number,
): Promise<CryptoKey> {
    if (recoveryKey.length !== 32) {
        throw new ZkCryptoError('format');
    }

    return hkdfAesKey(recoveryKey, userSalt(userId), HKDF_RECOVERY_INFO);
}

// ---------------------------------------------------------------------------
// User key pair
// ---------------------------------------------------------------------------

export type GeneratedKeyPair = {
    /** SPKI, base64 — goes to the server. */
    publicKey: string;
    /** PKCS#8 — wipe after wrapping. */
    privateKeyPkcs8: Bytes;
};

export async function generateUserKeyPair(): Promise<GeneratedKeyPair> {
    const pair = await subtle().generateKey(CURVE, true, ['deriveBits']);
    const spki = new Uint8Array(
        await subtle().exportKey('spki', pair.publicKey),
    );
    const pkcs8 = new Uint8Array(
        await subtle().exportKey('pkcs8', pair.privateKey),
    );

    return { publicKey: toBase64(spki), privateKeyPkcs8: pkcs8 };
}

export type WrappedPrivateKey = { iv: string; ciphertext: string };

const userKeyAad = (userId: number, method: UnlockMethod): Bytes =>
    utf8(`${USER_KEY_AAD}|user:${userId}|method:${method}`);

/** AES-256-GCM(unlockKey, random 96-bit IV, AAD = user + method). */
export async function wrapPrivateKey(
    pkcs8: Uint8Array,
    unlockKey: CryptoKey,
    userId: number,
    method: UnlockMethod,
): Promise<WrappedPrivateKey> {
    const iv = randomBytes(GCM_IV_BYTES);
    const ciphertext = await subtle().encrypt(
        {
            name: 'AES-GCM',
            iv,
            additionalData: userKeyAad(userId, method),
        },
        unlockKey,
        copyBytes(pkcs8),
    );

    return {
        iv: toBase64(iv),
        ciphertext: toBase64(new Uint8Array(ciphertext)),
    };
}

/** Returns the PKCS#8 bytes; throws ZkCryptoError('unwrap') on a wrong key. */
export async function unwrapPrivateKey(
    wrapped: WrappedPrivateKey,
    unlockKey: CryptoKey,
    userId: number,
    method: UnlockMethod,
): Promise<Bytes> {
    try {
        const plain = await subtle().decrypt(
            {
                name: 'AES-GCM',
                iv: fromBase64(wrapped.iv),
                additionalData: userKeyAad(userId, method),
            },
            unlockKey,
            fromBase64(wrapped.ciphertext),
        );

        return new Uint8Array(plain);
    } catch {
        throw new ZkCryptoError('unwrap');
    }
}

async function publicPoint(key: CryptoKey): Promise<string> {
    const jwk = await subtle().exportKey('jwk', key);

    return `${jwk.x}.${jwk.y}`;
}

/**
 * Imports an unwrapped private key for in-memory use (not extractable) after
 * checking it belongs to the public key the server holds — a swapped blob
 * or public key is rejected instead of silently used.
 */
export async function importPrivateKey(
    pkcs8: Uint8Array,
    expectedPublicKey: string,
): Promise<CryptoKey> {
    let point: string;
    let expected: string;

    try {
        const extractable = await subtle().importKey(
            'pkcs8',
            copyBytes(pkcs8),
            CURVE,
            true,
            ['deriveBits'],
        );
        point = await publicPoint(extractable);
        expected = await publicPoint(
            await subtle().importKey(
                'spki',
                fromBase64(expectedPublicKey),
                CURVE,
                true,
                [],
            ),
        );
    } catch {
        throw new ZkCryptoError('format');
    }

    if (point !== expected) {
        throw new ZkCryptoError('key_mismatch');
    }

    return subtle().importKey('pkcs8', copyBytes(pkcs8), CURVE, false, [
        'deriveBits',
    ]);
}

// ---------------------------------------------------------------------------
// Key fingerprint (stage 3)
// ---------------------------------------------------------------------------

/** Fingerprint length: 128 bits of SHA-256 (second preimage: 2^128 work). */
export const FINGERPRINT_BYTES = 16;

/**
 * Fingerprint of a public key as stored on the server (base64 SPKI):
 * SHA-256 over exactly the SPKI bytes that wrapTeamKey uses, the first 128
 * bits as 8 groups of 4 hex digits ("1A2B 3C4D …"). Two people compare it
 * over another channel (phone, in person) — a server that swapped the
 * public key cannot produce the same fingerprint.
 */
export async function publicKeyFingerprint(publicKey: string): Promise<string> {
    let spki: Bytes;

    try {
        spki = fromBase64(publicKey);
    } catch {
        throw new ZkCryptoError('format');
    }

    if (spki.length === 0) {
        throw new ZkCryptoError('format');
    }

    const digest = new Uint8Array(await subtle().digest('SHA-256', spki));
    const hex = Array.from(digest.slice(0, FINGERPRINT_BYTES), (byte) =>
        byte.toString(16).padStart(2, '0'),
    )
        .join('')
        .toUpperCase();

    return (hex.match(/.{4}/g) ?? []).join(' ');
}

// ---------------------------------------------------------------------------
// Team key
// ---------------------------------------------------------------------------

export type TeamKeyContext = {
    teamId: number;
    /** Recipient of the wrap. */
    userId: number;
    keyVersion: number;
};

export type WrappedTeamKey = {
    ephemeralPublicKey: string;
    iv: string;
    ciphertext: string;
};

export function generateTeamKey(): Bytes {
    return randomBytes(TEAM_KEY_BYTES);
}

const teamKeySalt = (ctx: TeamKeyContext): Bytes =>
    utf8(`${TEAM_KEY_INFO}|team:${ctx.teamId}|version:${ctx.keyVersion}`);

const teamKeyAad = (ctx: TeamKeyContext): Bytes =>
    utf8(
        `${TEAM_KEY_INFO}|team:${ctx.teamId}|user:${ctx.userId}|version:${ctx.keyVersion}`,
    );

async function teamKeyKek(
    privateKey: CryptoKey,
    publicKey: CryptoKey,
    ctx: TeamKeyContext,
): Promise<CryptoKey> {
    const shared = new Uint8Array(
        await subtle().deriveBits(
            { name: 'ECDH', public: publicKey },
            privateKey,
            256,
        ),
    );

    try {
        return await hkdfAesKey(shared, teamKeySalt(ctx), TEAM_KEY_INFO);
    } finally {
        wipe(shared);
    }
}

/**
 * Wraps a raw team key for a recipient: ephemeral-static ECDH (fresh sender
 * key pair + recipient's public key) → HKDF-SHA-256 (salt binds team id and
 * key_version, info "patchmetric/team-key/v1") → AES-256-GCM with AAD
 * binding team, recipient and key_version.
 */
export async function wrapTeamKey(
    rawTeamKey: Uint8Array,
    recipientPublicKey: string,
    ctx: TeamKeyContext,
): Promise<WrappedTeamKey> {
    if (rawTeamKey.length !== TEAM_KEY_BYTES) {
        throw new ZkCryptoError('format');
    }

    const recipient = await subtle().importKey(
        'spki',
        fromBase64(recipientPublicKey),
        CURVE,
        false,
        [],
    );
    const ephemeral = await subtle().generateKey(CURVE, true, ['deriveBits']);
    const kek = await teamKeyKek(ephemeral.privateKey, recipient, ctx);
    const iv = randomBytes(GCM_IV_BYTES);
    const ciphertext = await subtle().encrypt(
        { name: 'AES-GCM', iv, additionalData: teamKeyAad(ctx) },
        kek,
        copyBytes(rawTeamKey),
    );

    return {
        ephemeralPublicKey: toBase64(
            new Uint8Array(
                await subtle().exportKey('spki', ephemeral.publicKey),
            ),
        ),
        iv: toBase64(iv),
        ciphertext: toBase64(new Uint8Array(ciphertext)),
    };
}

/** Raw team key bytes (needed to re-wrap for another member). */
export async function unwrapTeamKeyRaw(
    wrapped: WrappedTeamKey,
    privateKey: CryptoKey,
    ctx: TeamKeyContext,
): Promise<Bytes> {
    try {
        const ephemeral = await subtle().importKey(
            'spki',
            fromBase64(wrapped.ephemeralPublicKey),
            CURVE,
            false,
            [],
        );
        const kek = await teamKeyKek(privateKey, ephemeral, ctx);
        const plain = new Uint8Array(
            await subtle().decrypt(
                {
                    name: 'AES-GCM',
                    iv: fromBase64(wrapped.iv),
                    additionalData: teamKeyAad(ctx),
                },
                kek,
                fromBase64(wrapped.ciphertext),
            ),
        );

        if (plain.length !== TEAM_KEY_BYTES) {
            throw new ZkCryptoError('format');
        }

        return plain;
    } catch {
        throw new ZkCryptoError('unwrap');
    }
}

/** Non-extractable AES-GCM key for field encryption. */
export function importTeamKey(raw: Uint8Array): Promise<CryptoKey> {
    return subtle().importKey('raw', copyBytes(raw), 'AES-GCM', false, [
        'encrypt',
        'decrypt',
    ]);
}

export async function unwrapTeamKey(
    wrapped: WrappedTeamKey,
    privateKey: CryptoKey,
    ctx: TeamKeyContext,
): Promise<CryptoKey> {
    const raw = await unwrapTeamKeyRaw(wrapped, privateKey, ctx);

    try {
        return await importTeamKey(raw);
    } finally {
        wipe(raw);
    }
}

// ---------------------------------------------------------------------------
// Field ciphertext (stage 2 uses these for asset fields)
// ---------------------------------------------------------------------------

export type FieldContext = {
    teamId: number;
    /** e.g. "asset", "asset_group" */
    recordType: string;
    recordId: number | string;
    /** e.g. "name", "addresses" */
    field: string;
};

const TOKEN = /^[a-z][a-z0-9_]{0,63}$/;
const RECORD_ID = /^[A-Za-z0-9-]{1,64}$/;
const FIELD_VALUE =
    /^zk1:([1-9][0-9]{0,8}):([A-Za-z0-9+/]+={0,2}):([A-Za-z0-9+/]+={0,2})$/;

function fieldAad(ctx: FieldContext, keyVersion: number): Bytes {
    if (
        !TOKEN.test(ctx.recordType) ||
        !TOKEN.test(ctx.field) ||
        !RECORD_ID.test(String(ctx.recordId)) ||
        !Number.isSafeInteger(ctx.teamId)
    ) {
        throw new ZkCryptoError('format', 'Invalid field context');
    }

    return utf8(
        `${FIELD_PREFIX}|team:${ctx.teamId}|${ctx.recordType}:${ctx.recordId}|field:${ctx.field}|version:${keyVersion}`,
    );
}

export function isFieldCiphertext(value: unknown): value is string {
    return typeof value === 'string' && FIELD_VALUE.test(value);
}

/** Key version a field ciphertext was written with (null: not a zk1 value). */
export function fieldKeyVersion(value: string): number | null {
    const match = FIELD_VALUE.exec(value);

    return match ? Number(match[1]) : null;
}

export async function encryptField(
    plaintext: string,
    teamKey: CryptoKey,
    keyVersion: number,
    ctx: FieldContext,
): Promise<string> {
    if (!Number.isInteger(keyVersion) || keyVersion < 1) {
        throw new ZkCryptoError('format');
    }

    const iv = randomBytes(GCM_IV_BYTES);
    const ciphertext = await subtle().encrypt(
        { name: 'AES-GCM', iv, additionalData: fieldAad(ctx, keyVersion) },
        teamKey,
        utf8(plaintext),
    );

    return `${FIELD_PREFIX}:${keyVersion}:${toBase64(iv)}:${toBase64(new Uint8Array(ciphertext))}`;
}

/**
 * Decrypts a zk1 value. `keyFor` resolves the team key of the version named
 * in the value. Throws ZkCryptoError on a malformed value, an unknown key
 * version, a tampered ciphertext or a value copied from another
 * team/record/field (AAD mismatch).
 */
export async function decryptField(
    value: string,
    keyFor: (keyVersion: number) => CryptoKey | null | undefined,
    ctx: FieldContext,
): Promise<string> {
    const match = FIELD_VALUE.exec(value);

    if (!match) {
        throw new ZkCryptoError('format');
    }

    const keyVersion = Number(match[1]);
    const key = keyFor(keyVersion);

    if (!key) {
        throw new ZkCryptoError('missing_key');
    }

    const iv = fromBase64(match[2]);

    if (iv.length !== GCM_IV_BYTES) {
        throw new ZkCryptoError('format');
    }

    const additionalData = fieldAad(ctx, keyVersion);

    try {
        const plain = await subtle().decrypt(
            { name: 'AES-GCM', iv, additionalData },
            key,
            fromBase64(match[3]),
        );

        return fromUtf8(new Uint8Array(plain));
    } catch {
        throw new ZkCryptoError('unwrap');
    }
}
