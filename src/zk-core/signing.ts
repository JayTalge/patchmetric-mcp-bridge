/**
 * Signed team key wraps (WebCrypto only, pure: no server I/O, no logging).
 *
 * Every user has, next to the ECDH key pair, an ECDSA P-256 signing key
 * pair. Whoever wraps a team key for someone (initial key, grant, rotation,
 * confirming an old wrap) signs a canonical statement about that wrap. A
 * browser or the local MCP bridge accepts a wrap only when it is signed by
 * the user themself or by a member whose fingerprint the user compared
 * (trust store) and the unwrapped key matches the signed key commitment —
 * a server (or anyone with write access to its database) can no longer
 * slip a member a team key of its choice.
 *
 * Key material derived from the user's ECDH private scalar d (only ever
 * available unlocked in the browser or bridge):
 *
 *   ikm  = d (32 bytes, from the JWK export of the PKCS#8 key)
 *   salt = "patchmetric/user-secret/v1|user:<id>"
 *   signing KEK  = HKDF-SHA-256(ikm, salt, "patchmetric/signing-key/v1")
 *   trust key    = HKDF-SHA-256(ikm, salt, "patchmetric/trust-store/v1")
 *
 * So every unlock method that opens the ECDH key (passphrase, passkey PRF,
 * recovery key) also opens the signing key and the trust store, and an
 * existing user gets a signing key on their next unlock without re-wrapping
 * anything per method.
 *
 * Fingerprint v2 (what two people compare out of band):
 *   SHA-256(lp("patchmetric/fingerprint/v2") ‖ lp(ECDH SPKI) ‖ lp(ECDSA SPKI))
 * shown as the first 128 bits in 8 groups of 4 hex digits; the full 32-byte
 * digest is the "key hash" bound into wrap statements.
 *
 * lp(x) = 4-byte big-endian length ‖ x. Integers are decimal ASCII.
 */
import type { WrappedTeamKey } from './crypto';
import { GCM_IV_BYTES, TEAM_KEY_BYTES, ZkCryptoError } from './crypto';
import type { Bytes } from './encoding';
import {
    bytesEqual,
    concatBytes,
    copyBytes,
    fromBase64,
    fromBase64Url,
    fromUtf8,
    randomBytes,
    toBase64,
    utf8,
    wipe,
} from './encoding';

export const SIGNATURE_BYTES = 64;
export const DIGEST_BYTES = 32;

export const WRAP_STATEMENT_TAG = 'patchmetric/team-key-wrap/v1';
export const KEY_COMMIT_TAG = 'patchmetric/team-key-commit/v1';
export const FINGERPRINT_V2_TAG = 'patchmetric/fingerprint/v2';
const SIGNING_KEY_INFO = 'patchmetric/signing-key/v1';
const TRUST_STORE_INFO = 'patchmetric/trust-store/v1';

const ECDH: EcKeyImportParams = { name: 'ECDH', namedCurve: 'P-256' };
const ECDSA: EcKeyImportParams = { name: 'ECDSA', namedCurve: 'P-256' };
const SIGN: EcdsaParams = { name: 'ECDSA', hash: 'SHA-256' };

const subtle = (): SubtleCrypto => globalThis.crypto.subtle;

async function sha256(data: Uint8Array): Promise<Bytes> {
    return new Uint8Array(await subtle().digest('SHA-256', copyBytes(data)));
}

/** 4-byte big-endian length prefix ‖ bytes. */
export function lp(data: Uint8Array): Bytes {
    const out = new Uint8Array(4 + data.length);
    new DataView(out.buffer).setUint32(0, data.length, false);
    out.set(data, 4);

    return out;
}

function positiveInt(value: number): Bytes {
    if (!Number.isSafeInteger(value) || value < 1) {
        throw new ZkCryptoError('format', 'Invalid statement integer');
    }

    return utf8(String(value));
}

function b64(value: string): Bytes {
    try {
        return fromBase64(value);
    } catch {
        throw new ZkCryptoError('format');
    }
}

// ---------------------------------------------------------------------------
// Secrets derived from the unlocked ECDH private key
// ---------------------------------------------------------------------------

export type UserSecrets = {
    /** AES-256-GCM, encrypts the signing private key */
    signingKek: CryptoKey;
    /** AES-256-GCM, encrypts the trust store */
    trustKey: CryptoKey;
};

async function hkdfKey(
    material: CryptoKey,
    salt: Bytes,
    info: string,
): Promise<CryptoKey> {
    return subtle().deriveKey(
        { name: 'HKDF', hash: 'SHA-256', salt, info: utf8(info) },
        material,
        { name: 'AES-GCM', length: 256 },
        false,
        ['encrypt', 'decrypt'],
    );
}

/** Derives the signing KEK and the trust store key from the ECDH PKCS#8. */
export async function deriveUserSecrets(
    ecdhPkcs8: Uint8Array,
    userId: number,
): Promise<UserSecrets> {
    let d: Bytes;

    try {
        const key = await subtle().importKey(
            'pkcs8',
            copyBytes(ecdhPkcs8),
            ECDH,
            true,
            ['deriveBits'],
        );
        const jwk = await subtle().exportKey('jwk', key);
        d = fromBase64Url(jwk.d ?? '');
    } catch {
        throw new ZkCryptoError('format');
    }

    if (d.length !== 32) {
        wipe(d);

        throw new ZkCryptoError('format');
    }

    try {
        const material = await subtle().importKey('raw', d, 'HKDF', false, [
            'deriveKey',
        ]);
        const salt = utf8(`patchmetric/user-secret/v1|user:${userId}`);

        return {
            signingKek: await hkdfKey(material, salt, SIGNING_KEY_INFO),
            trustKey: await hkdfKey(material, salt, TRUST_STORE_INFO),
        };
    } finally {
        wipe(d);
    }
}

// ---------------------------------------------------------------------------
// Signing key pair
// ---------------------------------------------------------------------------

export type SealedSigningKey = { iv: string; ciphertext: string };

export type SigningKeyPair = {
    /** SPKI, base64 — goes to the server */
    publicKey: string;
    /** non-extractable */
    privateKey: CryptoKey;
};

const signingAad = (userId: number, publicKey: string): Bytes =>
    utf8(`${SIGNING_KEY_INFO}|user:${userId}|key:${publicKey}`);

/** A fresh signing key pair and its private key sealed under the KEK. */
export async function createSigningKey(
    secrets: UserSecrets,
    userId: number,
): Promise<{ pair: SigningKeyPair; sealed: SealedSigningKey }> {
    const pair = await subtle().generateKey(ECDSA, true, ['sign', 'verify']);
    const publicKey = toBase64(
        new Uint8Array(await subtle().exportKey('spki', pair.publicKey)),
    );
    const pkcs8 = new Uint8Array(
        await subtle().exportKey('pkcs8', pair.privateKey),
    );

    try {
        const iv = randomBytes(GCM_IV_BYTES);
        const ciphertext = await subtle().encrypt(
            {
                name: 'AES-GCM',
                iv,
                additionalData: signingAad(userId, publicKey),
            },
            secrets.signingKek,
            pkcs8,
        );

        return {
            pair: {
                publicKey,
                privateKey: await subtle().importKey(
                    'pkcs8',
                    pkcs8,
                    ECDSA,
                    false,
                    ['sign'],
                ),
            },
            sealed: {
                iv: toBase64(iv),
                ciphertext: toBase64(new Uint8Array(ciphertext)),
            },
        };
    } finally {
        wipe(pkcs8);
    }
}

async function point(key: CryptoKey): Promise<string> {
    const jwk = await subtle().exportKey('jwk', key);

    return `${jwk.x}.${jwk.y}`;
}

/**
 * Opens the sealed signing key and checks it belongs to the signing public
 * key the server holds (the AAD binds it as well). Throws ZkCryptoError.
 */
export async function openSigningKey(
    sealed: SealedSigningKey,
    publicKey: string,
    secrets: UserSecrets,
    userId: number,
): Promise<SigningKeyPair> {
    let pkcs8: Bytes;

    try {
        pkcs8 = new Uint8Array(
            await subtle().decrypt(
                {
                    name: 'AES-GCM',
                    iv: b64(sealed.iv),
                    additionalData: signingAad(userId, publicKey),
                },
                secrets.signingKek,
                b64(sealed.ciphertext),
            ),
        );
    } catch {
        // The ECDH key opened fine, so this blob was not made with it.
        throw new ZkCryptoError('key_mismatch');
    }

    try {
        let matches: boolean;

        try {
            const own = await subtle().importKey('pkcs8', pkcs8, ECDSA, true, [
                'sign',
            ]);
            const expected = await subtle().importKey(
                'spki',
                b64(publicKey),
                ECDSA,
                true,
                ['verify'],
            );
            matches = (await point(own)) === (await point(expected));
        } catch {
            throw new ZkCryptoError('format');
        }

        if (!matches) {
            throw new ZkCryptoError('key_mismatch');
        }

        return {
            publicKey,
            privateKey: await subtle().importKey('pkcs8', pkcs8, ECDSA, false, [
                'sign',
            ]),
        };
    } finally {
        wipe(pkcs8);
    }
}

// ---------------------------------------------------------------------------
// Fingerprint v2 and key hash
// ---------------------------------------------------------------------------

/** Full 32-byte digest over both public keys (bound into statements). */
export async function userKeyHash(
    publicKey: string,
    signingPublicKey: string,
): Promise<Bytes> {
    const ecdh = b64(publicKey);
    const sign = b64(signingPublicKey);

    if (ecdh.length === 0 || sign.length === 0) {
        throw new ZkCryptoError('format');
    }

    return sha256(
        concatBytes(lp(utf8(FINGERPRINT_V2_TAG)), lp(ecdh), lp(sign)),
    );
}

export function formatFingerprint(digest: Uint8Array): string {
    const hex = Array.from(digest.slice(0, 16), (byte) =>
        byte.toString(16).padStart(2, '0'),
    )
        .join('')
        .toUpperCase();

    return (hex.match(/.{4}/g) ?? []).join(' ');
}

/** "1A2B 3C4D …" over the ECDH and the signing public key (v2). */
export async function userFingerprint(
    publicKey: string,
    signingPublicKey: string,
): Promise<string> {
    return formatFingerprint(await userKeyHash(publicKey, signingPublicKey));
}

// ---------------------------------------------------------------------------
// Key commitment and wrap statement
// ---------------------------------------------------------------------------

/** SHA-256("patchmetric/team-key-commit/v1" ‖ K). */
export async function teamKeyCommitment(
    rawTeamKey: Uint8Array,
): Promise<Bytes> {
    if (rawTeamKey.length !== TEAM_KEY_BYTES) {
        throw new ZkCryptoError('format');
    }

    return sha256(concatBytes(utf8(KEY_COMMIT_TAG), rawTeamKey));
}

export type WrapStatement = {
    teamId: number;
    recipientId: number;
    /** userKeyHash() of the recipient's keys the wrap was made for */
    recipientKeyHash: Uint8Array;
    keyVersion: number;
    wrap: WrappedTeamKey;
    signerId: number;
    /** teamKeyCommitment() of the wrapped key */
    commitment: Uint8Array;
    /** rotation: commitment of the previous version's key; else null */
    prevCommitment: Uint8Array | null;
};

/**
 * Canonical bytes of a wrap statement:
 *   lp(tag) ‖ lp(team id) ‖ lp(recipient id) ‖ lp(recipient key hash) ‖
 *   lp(key version) ‖ lp(ephemeral SPKI) ‖ lp(iv) ‖ lp(ciphertext) ‖
 *   lp(signer id) ‖ lp(commitment) ‖ lp(prev commitment or empty)
 */
export function encodeWrapStatement(s: WrapStatement): Bytes {
    if (
        s.recipientKeyHash.length !== DIGEST_BYTES ||
        s.commitment.length !== DIGEST_BYTES ||
        (s.prevCommitment !== null && s.prevCommitment.length !== DIGEST_BYTES)
    ) {
        throw new ZkCryptoError('format', 'Invalid statement digest');
    }

    return concatBytes(
        lp(utf8(WRAP_STATEMENT_TAG)),
        lp(positiveInt(s.teamId)),
        lp(positiveInt(s.recipientId)),
        lp(s.recipientKeyHash),
        lp(positiveInt(s.keyVersion)),
        lp(b64(s.wrap.ephemeralPublicKey)),
        lp(b64(s.wrap.iv)),
        lp(b64(s.wrap.ciphertext)),
        lp(positiveInt(s.signerId)),
        lp(s.commitment),
        lp(s.prevCommitment ?? new Uint8Array(0)),
    );
}

/** ECDSA P-256 / SHA-256, raw r ‖ s (64 bytes), base64. */
export async function signStatement(
    statement: WrapStatement,
    signingKey: CryptoKey,
): Promise<string> {
    const signature = await subtle().sign(
        SIGN,
        signingKey,
        encodeWrapStatement(statement),
    );

    return toBase64(new Uint8Array(signature));
}

export async function verifyStatement(
    statement: WrapStatement,
    signature: string,
    signingPublicKey: string,
): Promise<boolean> {
    try {
        const sig = fromBase64(signature);

        if (sig.length !== SIGNATURE_BYTES) {
            return false;
        }

        const key = await subtle().importKey(
            'spki',
            fromBase64(signingPublicKey),
            ECDSA,
            false,
            ['verify'],
        );

        return await subtle().verify(
            SIGN,
            key,
            sig,
            encodeWrapStatement(statement),
        );
    } catch {
        return false;
    }
}

export function sameDigest(a: string | null, b: Uint8Array): boolean {
    if (a === null) {
        return false;
    }

    try {
        return bytesEqual(fromBase64(a), b);
    } catch {
        return false;
    }
}

// ---------------------------------------------------------------------------
// Trust store: fingerprints of other members this user compared
// ---------------------------------------------------------------------------

export type TrustedMember = {
    /** ECDH public key (SPKI, base64) */
    ecdh: string;
    /** signing public key (SPKI, base64) */
    sign: string;
    /** when the fingerprint was compared (ISO 8601) */
    at: string;
};

export type TrustStore = {
    v: 1;
    /** bumped on every write; part of the AAD (rollback detection) */
    counter: number;
    /** by user id */
    members: Record<string, TrustedMember>;
    /**
     * "<team id>:<key version>" of unsigned wraps this user held when they
     * got their signing key (cut-over): only these may be confirmed later.
     */
    legacy: string[];
};

export type SealedTrustStore = {
    counter: number;
    iv: string;
    ciphertext: string;
};

const trustAad = (userId: number, counter: number): Bytes =>
    utf8(`${TRUST_STORE_INFO}|user:${userId}|counter:${counter}`);

export function emptyTrustStore(
    counter = 0,
    legacy: string[] = [],
): TrustStore {
    return { v: 1, counter, members: {}, legacy: [...new Set(legacy)].sort() };
}

export async function sealTrustStore(
    store: TrustStore,
    trustKey: CryptoKey,
    userId: number,
): Promise<SealedTrustStore> {
    if (!Number.isSafeInteger(store.counter) || store.counter < 1) {
        throw new ZkCryptoError('format');
    }

    const iv = randomBytes(GCM_IV_BYTES);
    const ciphertext = await subtle().encrypt(
        {
            name: 'AES-GCM',
            iv,
            additionalData: trustAad(userId, store.counter),
        },
        trustKey,
        utf8(JSON.stringify(store)),
    );

    return {
        counter: store.counter,
        iv: toBase64(iv),
        ciphertext: toBase64(new Uint8Array(ciphertext)),
    };
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
    typeof value === 'object' && value !== null && !Array.isArray(value);

/** Decrypts and shape-checks a trust store; throws ZkCryptoError. */
export async function openTrustStore(
    sealed: SealedTrustStore,
    trustKey: CryptoKey,
    userId: number,
): Promise<TrustStore> {
    let parsed: unknown;

    try {
        const plain = await subtle().decrypt(
            {
                name: 'AES-GCM',
                iv: b64(sealed.iv),
                additionalData: trustAad(userId, sealed.counter),
            },
            trustKey,
            b64(sealed.ciphertext),
        );
        parsed = JSON.parse(fromUtf8(new Uint8Array(plain)));
    } catch {
        throw new ZkCryptoError('unwrap');
    }

    if (
        !isRecord(parsed) ||
        parsed.v !== 1 ||
        parsed.counter !== sealed.counter ||
        !isRecord(parsed.members) ||
        !Array.isArray(parsed.legacy)
    ) {
        throw new ZkCryptoError('format');
    }

    const members: Record<string, TrustedMember> = {};

    for (const [id, entry] of Object.entries(parsed.members)) {
        if (
            /^[1-9][0-9]{0,15}$/.test(id) &&
            isRecord(entry) &&
            typeof entry.ecdh === 'string' &&
            typeof entry.sign === 'string' &&
            typeof entry.at === 'string'
        ) {
            members[id] = { ecdh: entry.ecdh, sign: entry.sign, at: entry.at };
        }
    }

    return {
        v: 1,
        counter: sealed.counter,
        members,
        legacy: parsed.legacy.filter(
            (x): x is string => typeof x === 'string' && /^\d+:\d+$/.test(x),
        ),
    };
}

export type MemberKeys = {
    userId: number;
    publicKey: string;
    signingPublicKey: string;
};

/** The member's current keys are exactly the ones this user compared. */
export function isTrusted(store: TrustStore, member: MemberKeys): boolean {
    const entry = store.members[String(member.userId)];

    return (
        entry !== undefined &&
        entry.ecdh === member.publicKey &&
        entry.sign === member.signingPublicKey
    );
}

/** A new store (counter + 1) with the member's compared keys. */
export function withTrusted(store: TrustStore, member: MemberKeys): TrustStore {
    return {
        ...store,
        counter: store.counter + 1,
        members: {
            ...store.members,
            [String(member.userId)]: {
                ecdh: member.publicKey,
                sign: member.signingPublicKey,
                at: new Date().toISOString(),
            },
        },
    };
}

export const legacyKey = (teamId: number, keyVersion: number): string =>
    `${teamId}:${keyVersion}`;
