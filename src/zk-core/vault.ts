/**
 * High-level zero-knowledge flows on top of crypto.ts: key setup, opening
 * the private key with an unlock method, (re-)wrapping it for unlock
 * methods and team key handling. Server I/O stays in the callers (api.ts);
 * the results here are exactly what the endpoints take.
 */
import type { UnlockMethod } from './crypto';
import {
    deriveFromPassphrase,
    deriveFromPrf,
    deriveFromRecoveryKey,
    generateTeamKey,
    generateUserKeyPair,
    importPrivateKey,
    importTeamKey,
    MIN_PASSPHRASE_LENGTH,
    PBKDF2_ITERATIONS,
    PBKDF2_SALT_BYTES,
    PRF_SALT_BYTES,
    unwrapPrivateKey,
    unwrapTeamKeyRaw,
    wrapPrivateKey,
    wrapTeamKey,
    ZkCryptoError,
} from './crypto';
import type { Bytes } from './encoding';
import { fromBase64, randomBytes, toBase64, wipe } from './encoding';
import * as keyring from './keyring';
import { evaluatePrf } from './prf';
import {
    decodeRecoveryKey,
    encodeRecoveryKey,
    generateRecoveryKey,
} from './recovery';
import type { MemberKeys, SealedSigningKey, SealedTrustStore } from './signing';
import {
    createSigningKey,
    deriveUserSecrets,
    emptyTrustStore,
    isTrusted,
    legacyKey,
    sealTrustStore,
    signStatement,
    teamKeyCommitment,
    userKeyHash,
} from './signing';
import type {
    KeyBundle,
    PasskeyWrap,
    PassphraseWrap,
    TeamKeyState,
    TeamKeyWrapRecord,
} from './types';
import type { SigningMigration, UserKeys, WrapRejection } from './user-keys';
import {
    asWrappedTeamKey,
    buildUserKeys,
    openVerifiedTeamKeyRaw,
    verifyWraps,
} from './user-keys';

export type UnlockSecret =
    | { method: 'passphrase'; passphrase: string }
    | { method: 'recovery'; recoveryKey: string }
    | { method: 'passkey' };

export function passphraseAcceptable(passphrase: string): boolean {
    return [...passphrase.normalize('NFKC')].length >= MIN_PASSPHRASE_LENGTH;
}

export async function wrapWithPassphrase(
    pkcs8: Uint8Array,
    userId: number,
    passphrase: string,
): Promise<PassphraseWrap> {
    if (!passphraseAcceptable(passphrase)) {
        throw new ZkCryptoError('weak_parameters');
    }

    const salt = randomBytes(PBKDF2_SALT_BYTES);
    const key = await deriveFromPassphrase(passphrase, salt, PBKDF2_ITERATIONS);
    const wrapped = await wrapPrivateKey(pkcs8, key, userId, 'passphrase');

    return {
        kdf_salt: toBase64(salt),
        kdf_iterations: PBKDF2_ITERATIONS,
        ...wrapped,
    };
}

/** New recovery key: the wrap for the server and the text for the user. */
export async function wrapWithNewRecoveryKey(
    pkcs8: Uint8Array,
    userId: number,
): Promise<{ wrap: { iv: string; ciphertext: string }; text: string }> {
    const recovery = generateRecoveryKey();

    try {
        const key = await deriveFromRecoveryKey(recovery, userId);

        return {
            wrap: await wrapPrivateKey(pkcs8, key, userId, 'recovery'),
            text: await encodeRecoveryKey(recovery),
        };
    } finally {
        wipe(recovery);
    }
}

/**
 * Passkey wrap: asks the browser for a passkey assertion with PRF. Null
 * when the browser/authenticator has no PRF (option not offered then).
 */
export async function wrapWithPasskey(
    pkcs8: Uint8Array,
    userId: number,
    label: string | null,
): Promise<PasskeyWrap | null> {
    const salt = randomBytes(PRF_SALT_BYTES);
    const result = await evaluatePrf({ defaultSalt: salt });

    if (!result) {
        return null;
    }

    try {
        const key = await deriveFromPrf(result.output, userId);

        return {
            prf_salt: toBase64(salt),
            credential_id: result.credentialId,
            label,
            ...(await wrapPrivateKey(pkcs8, key, userId, 'passkey')),
        };
    } finally {
        wipe(result.output);
    }
}

export type PreparedSetup = {
    payload: {
        public_key: string;
        passphrase: PassphraseWrap;
        recovery: { iv: string; ciphertext: string };
        signing_public_key: string;
        signing_key: SealedSigningKey;
        trust_store: SealedTrustStore;
    };
    /** Show once, then forget. */
    recoveryKeyText: string;
    /** For the keyring once the server stored the bundle. */
    keys: UserKeys;
};

/**
 * Generates the key pair, the signing key pair, an empty trust store and
 * the two mandatory unlock wraps (nothing is sent).
 */
export async function prepareSetup(
    userId: number,
    passphrase: string,
): Promise<PreparedSetup> {
    const pair = await generateUserKeyPair();

    try {
        const passphraseWrap = await wrapWithPassphrase(
            pair.privateKeyPkcs8,
            userId,
            passphrase,
        );
        const recovery = await wrapWithNewRecoveryKey(
            pair.privateKeyPkcs8,
            userId,
        );

        const secrets = await deriveUserSecrets(pair.privateKeyPkcs8, userId);
        const signing = await createSigningKey(secrets, userId);
        const trust = emptyTrustStore(1);

        return {
            payload: {
                public_key: pair.publicKey,
                passphrase: passphraseWrap,
                recovery: recovery.wrap,
                signing_public_key: signing.pair.publicKey,
                signing_key: signing.sealed,
                trust_store: await sealTrustStore(
                    trust,
                    secrets.trustKey,
                    userId,
                ),
            },
            recoveryKeyText: recovery.text,
            keys: {
                userId,
                publicKey: pair.publicKey,
                privateKey: await importPrivateKey(
                    pair.privateKeyPkcs8,
                    pair.publicKey,
                ),
                signing: signing.pair,
                keyHash: await userKeyHash(
                    pair.publicKey,
                    signing.pair.publicKey,
                ),
                trustKey: secrets.trustKey,
                trust,
                trustStatus: 'ok',
            },
        };
    } finally {
        wipe(pair.privateKeyPkcs8);
    }
}

function methodOf(bundle: KeyBundle, method: UnlockMethod) {
    const row = bundle.methods.find((m) => m.method === method);

    if (!row) {
        throw new ZkCryptoError('missing_key');
    }

    return row;
}

/**
 * Opens the private key with one unlock method. Returns the PKCS#8 bytes
 * (caller wipes them) and the non-extractable key, both checked against the
 * public key in the bundle. Throws ZkCryptoError('unwrap') on a wrong
 * passphrase/recovery key, RecoveryKeyError on a mistyped recovery key.
 */
export async function openPrivateKey(
    bundle: KeyBundle,
    userId: number,
    secret: UnlockSecret,
): Promise<{ pkcs8: Bytes; privateKey: CryptoKey }> {
    let pkcs8: Bytes;

    if (secret.method === 'passphrase') {
        const row = methodOf(bundle, 'passphrase');
        const key = await deriveFromPassphrase(
            secret.passphrase,
            fromBase64(row.kdf_salt ?? ''),
            row.kdf_iterations ?? 0,
        );
        pkcs8 = await unwrapPrivateKey(row, key, userId, 'passphrase');
    } else if (secret.method === 'recovery') {
        const row = methodOf(bundle, 'recovery');
        const raw = await decodeRecoveryKey(secret.recoveryKey);

        try {
            const key = await deriveFromRecoveryKey(raw, userId);
            pkcs8 = await unwrapPrivateKey(row, key, userId, 'recovery');
        } finally {
            wipe(raw);
        }
    } else {
        const rows = bundle.methods.filter(
            (m) => m.method === 'passkey' && m.credential_id && m.prf_salt,
        );

        if (rows.length === 0) {
            throw new ZkCryptoError('missing_key');
        }

        const result = await evaluatePrf({
            salts: Object.fromEntries(
                rows.map((m) => [m.credential_id!, fromBase64(m.prf_salt!)]),
            ),
        });
        const row = rows.find((m) => m.credential_id === result?.credentialId);

        if (!result || !row) {
            throw new ZkCryptoError('unwrap');
        }

        try {
            const key = await deriveFromPrf(result.output, userId);
            pkcs8 = await unwrapPrivateKey(row, key, userId, 'passkey');
        } finally {
            wipe(result.output);
        }
    }

    try {
        return {
            pkcs8,
            privateKey: await importPrivateKey(pkcs8, bundle.public_key),
        };
    } catch (error) {
        wipe(pkcs8);

        throw error;
    }
}

/**
 * Opens the private key and builds the user's key set (signing key, trust
 * store). A bundle from before signed wraps yields a `migration` (new
 * signing key + trust store) the caller has to store before using the keys.
 */
export async function openUserKeys(
    bundle: KeyBundle,
    userId: number,
    secret: UnlockSecret,
    minCounter: number | null = null,
): Promise<{ keys: UserKeys; migration: SigningMigration | null }> {
    const { pkcs8, privateKey } = await openPrivateKey(bundle, userId, secret);

    try {
        return await buildUserKeys(
            bundle,
            userId,
            pkcs8,
            privateKey,
            minCounter,
        );
    } finally {
        wipe(pkcs8);
    }
}

/**
 * Unlocks the in-memory keyring for this tab. `storeMigration` persists a
 * newly created signing key first (keys are only used once the server
 * holds it, so nothing gets signed with a key nobody can verify later).
 */
export async function unlock(
    bundle: KeyBundle,
    userId: number,
    secret: UnlockSecret,
    options: {
        minCounter?: number | null;
        storeMigration?: (migration: SigningMigration) => Promise<void>;
    } = {},
): Promise<UserKeys> {
    const { keys, migration } = await openUserKeys(
        bundle,
        userId,
        secret,
        options.minCounter ?? null,
    );

    if (migration !== null) {
        if (!options.storeMigration) {
            throw new ZkCryptoError('missing_key');
        }

        await options.storeMigration(migration);
    }

    keyring.unlock(keys);

    return keys;
}

/**
 * Runs `action` with the opened PKCS#8 bytes (re-wrapping for a new unlock
 * method) and wipes them afterwards.
 */
export async function withPrivateKeyMaterial<T>(
    bundle: KeyBundle,
    userId: number,
    secret: UnlockSecret,
    action: (pkcs8: Bytes) => Promise<T>,
): Promise<T> {
    const { pkcs8 } = await openPrivateKey(bundle, userId, secret);

    try {
        return await action(pkcs8);
    } finally {
        wipe(pkcs8);
    }
}

// ---------------------------------------------------------------------------
// Team keys (every wrap signed, see signing.ts / user-keys.ts)
// ---------------------------------------------------------------------------

/** A wrap as the endpoints take it: wrap bytes, signature, commitments. */
export type SignedWrap = {
    ephemeral_public_key: string;
    iv: string;
    ciphertext: string;
    signature: string;
    key_commitment: string;
    prev_commitment: string | null;
};

/** The recipient of a wrap: id, ECDH key and key hash (both keys). */
export type WrapRecipient = {
    userId: number;
    publicKey: string;
    keyHash: Uint8Array;
};

/**
 * Wraps the raw team key for one recipient and signs the statement with
 * the signer's key.
 */
export async function signedWrap(
    raw: Uint8Array,
    recipient: WrapRecipient,
    teamId: number,
    keyVersion: number,
    signer: UserKeys,
    prevCommitment: Uint8Array | null = null,
): Promise<SignedWrap> {
    const wrap = await wrapTeamKey(raw, recipient.publicKey, {
        teamId,
        userId: recipient.userId,
        keyVersion,
    });
    const commitment = await teamKeyCommitment(raw);
    const signature = await signStatement(
        {
            teamId,
            recipientId: recipient.userId,
            recipientKeyHash: recipient.keyHash,
            keyVersion,
            wrap,
            signerId: signer.userId,
            commitment,
            prevCommitment,
        },
        signer.signing.privateKey,
    );

    return {
        ephemeral_public_key: wrap.ephemeralPublicKey,
        iv: wrap.iv,
        ciphertext: wrap.ciphertext,
        signature,
        key_commitment: toBase64(commitment),
        prev_commitment: prevCommitment ? toBase64(prevCommitment) : null,
    };
}

export const selfRecipient = (keys: UserKeys): WrapRecipient => ({
    userId: keys.userId,
    publicKey: keys.publicKey,
    keyHash: keys.keyHash,
});

/**
 * Recipient from a member's server-served keys, only when they are exactly
 * the keys this user compared (trust store). Throws ZkCryptoError
 * ('untrusted') otherwise.
 */
export async function trustedRecipient(
    keys: UserKeys,
    member: MemberKeys,
): Promise<WrapRecipient> {
    if (member.userId === keys.userId) {
        return selfRecipient(keys);
    }

    if (!isTrusted(keys.trust, member)) {
        throw new ZkCryptoError('untrusted');
    }

    return {
        userId: member.userId,
        publicKey: member.publicKey,
        keyHash: await userKeyHash(member.publicKey, member.signingPublicKey),
    };
}

/** The first team key (version 1), wrapped for and signed by its creator. */
export async function createInitialTeamKey(
    teamId: number,
    keys: UserKeys,
): Promise<{ wrap: SignedWrap; key: CryptoKey }> {
    const raw = generateTeamKey();

    try {
        return {
            wrap: await signedWrap(raw, selfRecipient(keys), teamId, 1, keys),
            key: await importTeamKey(raw),
        };
    } finally {
        wipe(raw);
    }
}

export type LoadedTeamKeys = {
    /** versions now in the keyring */
    opened: number[];
    /** versions refused, with why and who signed them */
    rejected: {
        keyVersion: number;
        reason: WrapRejection;
        signerId: number | null;
    }[];
    /** key commitment per opened version (rotation chain) */
    commitments: Map<number, Uint8Array>;
};

/**
 * Verifies and unwraps the member's team key wraps into the keyring. Only
 * wraps signed by the user or a compared member whose key matches the
 * signed commitment are used; the others are reported, never used.
 */
export async function loadTeamKeys(
    state: TeamKeyState,
    userId: number,
): Promise<LoadedTeamKeys> {
    const keys = keyring.userKeysFor(userId);

    if (!keys) {
        throw new ZkCryptoError('missing_key');
    }

    const verified = await verifyWraps(state.wraps, keys, state.team_id);
    const opened: number[] = [];

    for (const [version, raw] of verified.raw) {
        try {
            keyring.setTeamKey(
                state.team_id,
                version,
                await importTeamKey(raw),
            );
            opened.push(version);
        } finally {
            wipe(raw);
        }
    }

    return {
        opened: opened.sort((a, b) => a - b),
        rejected: verified.rejected,
        commitments: verified.commitments,
    };
}

/**
 * Re-wraps the granter's own (verified) team key of one version for a
 * member whose fingerprint the granter compared — the grant payload.
 */
export async function wrapTeamKeyForMember(
    state: TeamKeyState,
    granterId: number,
    keyVersion: number,
    recipient: MemberKeys,
): Promise<SignedWrap> {
    const keys = keyring.userKeysFor(granterId);

    if (!keys) {
        throw new ZkCryptoError('missing_key');
    }

    const target = await trustedRecipient(keys, recipient);
    const raw = await openVerifiedTeamKeyRaw(
        state.wraps,
        keys,
        state.team_id,
        keyVersion,
    );

    try {
        return await signedWrap(raw, target, state.team_id, keyVersion, keys);
    } finally {
        wipe(raw);
    }
}

/**
 * One-time confirmation of an unsigned wrap from before signed wraps that
 * the user held at their cut-over (trust store "legacy"): signs the
 * existing wrap as the user themself. Trust on first use — it cannot prove
 * where the old wrap came from, which is why only cut-over wraps qualify.
 */
export async function confirmLegacyWrap(
    state: TeamKeyState,
    userId: number,
    keyVersion: number,
): Promise<{ key_version: number; signature: string; key_commitment: string }> {
    const keys = keyring.userKeysFor(userId);
    const wrap: TeamKeyWrapRecord | undefined = state.wraps.find(
        (w) => w.key_version === keyVersion,
    );

    if (!keys || !wrap) {
        throw new ZkCryptoError('missing_key');
    }

    if (
        wrap.signature ||
        !keys.trust.legacy.includes(legacyKey(state.team_id, keyVersion))
    ) {
        throw new ZkCryptoError('untrusted');
    }

    const raw = await unwrapTeamKeyRaw(
        asWrappedTeamKey(wrap),
        keys.privateKey,
        { teamId: state.team_id, userId, keyVersion },
    );

    try {
        const commitment = await teamKeyCommitment(raw);
        const signature = await signStatement(
            {
                teamId: state.team_id,
                recipientId: userId,
                recipientKeyHash: keys.keyHash,
                keyVersion,
                wrap: asWrappedTeamKey(wrap),
                signerId: userId,
                commitment,
                prevCommitment: null,
            },
            keys.signing.privateKey,
        );

        return {
            key_version: keyVersion,
            signature,
            key_commitment: toBase64(commitment),
        };
    } finally {
        wipe(raw);
    }
}
