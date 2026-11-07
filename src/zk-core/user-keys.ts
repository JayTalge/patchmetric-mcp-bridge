/**
 * The unlocked key set of one user (ECDH private key, signing key, trust
 * store) and the one place that decides whether a team key wrap is
 * accepted. Pure: no server I/O, no keyring access — the browser (vault.ts,
 * keyring.ts) and the local MCP bridge (packages/mcp-bridge) both use it.
 *
 * A wrap is accepted only when
 *  1. it carries a signature, signer id and key commitment,
 *  2. the signer is the user themself (own signing key, authenticated by
 *     decrypting it with the ECDH-derived key) or a member in the user's
 *     trust store (fingerprint compared out of band),
 *  3. the signature verifies over the canonical statement rebuilt locally
 *     — team id, own user id and own key hash, key version, the wrap bytes
 *     as served, signer id, commitment, previous commitment — and
 *  4. the unwrapped key matches the commitment.
 * The server flag fingerprint_verified plays no part in it.
 */
import type { WrappedTeamKey } from './crypto';
import { unwrapTeamKeyRaw, ZkCryptoError } from './crypto';
import type { Bytes } from './encoding';
import { fromBase64, wipe } from './encoding';
import type {
    SealedSigningKey,
    SealedTrustStore,
    SigningKeyPair,
    TrustStore,
    UserSecrets,
} from './signing';
import {
    createSigningKey,
    deriveUserSecrets,
    emptyTrustStore,
    legacyKey,
    openSigningKey,
    openTrustStore,
    sameDigest,
    sealTrustStore,
    teamKeyCommitment,
    userKeyHash,
    verifyStatement,
} from './signing';
import type { KeyBundle, TeamKeyWrapRecord } from './types';

/**
 * ok: stored and opened; new: created just now (first unlock with signed
 * wraps); missing: the user has a signing key but the server has no trust
 * store (deleted) — compare fingerprints again; rollback: an older store
 * than this browser saw before; invalid: the stored blob does not decrypt.
 */
export type TrustStatus = 'ok' | 'new' | 'missing' | 'rollback' | 'invalid';

export type UserKeys = {
    userId: number;
    /** ECDH public key (SPKI, base64) */
    publicKey: string;
    privateKey: CryptoKey;
    signing: SigningKeyPair;
    /** userKeyHash(publicKey, signing.publicKey) */
    keyHash: Bytes;
    trustKey: CryptoKey;
    trust: TrustStore;
    trustStatus: TrustStatus;
};

/** What the server has to store after the first unlock with signed wraps. */
export type SigningMigration = {
    signing_public_key: string;
    signing_key: SealedSigningKey;
    trust_store: SealedTrustStore;
};

/**
 * Builds the key set from an opened ECDH key. A bundle without signing key
 * gets a new one (returned as `migration`, the caller stores it) together
 * with a new trust store that remembers the user's unsigned wraps of that
 * moment as confirmable. `minCounter`: highest trust store counter this
 * device saw before (rollback check; null: unknown).
 */
export async function buildUserKeys(
    bundle: KeyBundle,
    userId: number,
    pkcs8: Uint8Array,
    privateKey: CryptoKey,
    minCounter: number | null = null,
): Promise<{ keys: UserKeys; migration: SigningMigration | null }> {
    const secrets = await deriveUserSecrets(pkcs8, userId);
    let signing: SigningKeyPair;
    let migration: SigningMigration | null = null;
    let trust: TrustStore;
    let trustStatus: TrustStatus;

    if (bundle.signing_public_key && bundle.signing_key) {
        signing = await openSigningKey(
            bundle.signing_key,
            bundle.signing_public_key,
            secrets,
            userId,
        );
        ({ trust, trustStatus } = await openTrust(
            bundle,
            secrets,
            userId,
            minCounter,
        ));
    } else {
        // Trust stores are only ever made together with a signing key. One
        // that opens with this key pair means the signing key existed and
        // the server dropped it: never replace it silently (the user's
        // fingerprint would change under their feet).
        if (bundle.trust_store) {
            const existing = await openTrustStore(
                bundle.trust_store,
                secrets.trustKey,
                userId,
            ).catch(() => null);

            if (existing !== null) {
                throw new ZkCryptoError('key_mismatch');
            }
        }

        const created = await createSigningKey(secrets, userId);
        signing = created.pair;
        trust = emptyTrustStore(
            Math.max(minCounter ?? 0, bundle.trust_store?.counter ?? 0) + 1,
            (bundle.unsigned_wraps ?? []).map((w) =>
                legacyKey(w.team_id, w.key_version),
            ),
        );
        trustStatus = 'new';
        migration = {
            signing_public_key: signing.publicKey,
            signing_key: created.sealed,
            trust_store: await sealTrustStore(trust, secrets.trustKey, userId),
        };
    }

    return {
        keys: {
            userId,
            publicKey: bundle.public_key,
            privateKey,
            signing,
            keyHash: await userKeyHash(bundle.public_key, signing.publicKey),
            trustKey: secrets.trustKey,
            trust,
            trustStatus,
        },
        migration,
    };
}

async function openTrust(
    bundle: KeyBundle,
    secrets: UserSecrets,
    userId: number,
    minCounter: number | null,
): Promise<{ trust: TrustStore; trustStatus: TrustStatus }> {
    const sealed = bundle.trust_store ?? null;

    if (sealed === null) {
        // Next write starts above anything this device saw.
        return {
            trust: emptyTrustStore(minCounter ?? 0),
            trustStatus: 'missing',
        };
    }

    try {
        const trust = await openTrustStore(sealed, secrets.trustKey, userId);

        return {
            trust,
            trustStatus:
                minCounter !== null && trust.counter < minCounter
                    ? 'rollback'
                    : 'ok',
        };
    } catch {
        return {
            trust: emptyTrustStore(Math.max(minCounter ?? 0, sealed.counter)),
            trustStatus: 'invalid',
        };
    }
}

// ---------------------------------------------------------------------------
// Wrap verification
// ---------------------------------------------------------------------------

/**
 * unsigned: no signature (a wrap from before signed wraps); legacy: such a
 * wrap that the user may confirm (it existed at their cut-over); untrusted:
 * signed by a member whose fingerprint the user has not compared;
 * signature: the signature does not match (tampered wrap or swapped key);
 * commitment: the key inside is not the one that was signed; chain: the
 * rotation names another previous key than the one the user holds;
 * unwrap: not made for this user's key pair.
 */
export type WrapRejection =
    | 'unsigned'
    | 'legacy'
    | 'untrusted'
    | 'signature'
    | 'commitment'
    | 'chain'
    | 'unwrap';

export type WrapVerdict =
    | { ok: true; raw: Bytes; commitment: Bytes }
    | { ok: false; reason: WrapRejection; signerId: number | null };

export const asWrappedTeamKey = (wrap: TeamKeyWrapRecord): WrappedTeamKey => ({
    ephemeralPublicKey: wrap.ephemeral_public_key,
    iv: wrap.iv,
    ciphertext: wrap.ciphertext,
});

function digest(value: string | null | undefined): Bytes | null {
    if (typeof value !== 'string') {
        return null;
    }

    try {
        const bytes = fromBase64(value);

        return bytes.length === 32 ? bytes : null;
    } catch {
        return null;
    }
}

/**
 * Checks one wrap of the user and returns the raw team key (caller wipes
 * it) or why it is refused. Never throws for a bad wrap.
 */
export async function verifyWrap(
    wrap: TeamKeyWrapRecord,
    keys: UserKeys,
    teamId: number,
): Promise<WrapVerdict> {
    const signerId = wrap.signed_by ?? null;
    const commitment = digest(wrap.key_commitment);

    if (!wrap.signature || signerId === null || commitment === null) {
        return {
            ok: false,
            reason: keys.trust.legacy.includes(
                legacyKey(teamId, wrap.key_version),
            )
                ? 'legacy'
                : 'unsigned',
            signerId,
        };
    }

    const signingPublicKey =
        signerId === keys.userId
            ? keys.signing.publicKey
            : (keys.trust.members[String(signerId)]?.sign ?? null);

    if (signingPublicKey === null) {
        return { ok: false, reason: 'untrusted', signerId };
    }

    const prevCommitment =
        wrap.prev_commitment === null || wrap.prev_commitment === undefined
            ? null
            : digest(wrap.prev_commitment);

    if (wrap.prev_commitment && prevCommitment === null) {
        return { ok: false, reason: 'signature', signerId };
    }

    const valid = await verifyStatement(
        {
            teamId,
            recipientId: keys.userId,
            recipientKeyHash: keys.keyHash,
            keyVersion: wrap.key_version,
            wrap: asWrappedTeamKey(wrap),
            signerId,
            commitment,
            prevCommitment,
        },
        wrap.signature,
        signingPublicKey,
    );

    if (!valid) {
        return { ok: false, reason: 'signature', signerId };
    }

    let raw: Bytes;

    try {
        raw = await unwrapTeamKeyRaw(asWrappedTeamKey(wrap), keys.privateKey, {
            teamId,
            userId: keys.userId,
            keyVersion: wrap.key_version,
        });
    } catch {
        return { ok: false, reason: 'unwrap', signerId };
    }

    const actual = await teamKeyCommitment(raw);

    if (!sameDigest(wrap.key_commitment ?? null, actual)) {
        wipe(raw);

        return { ok: false, reason: 'commitment', signerId };
    }

    return { ok: true, raw, commitment: actual };
}

export type VerifiedWraps = {
    /** key version → raw team key (caller wipes) */
    raw: Map<number, Bytes>;
    commitments: Map<number, Bytes>;
    rejected: {
        keyVersion: number;
        reason: WrapRejection;
        signerId: number | null;
    }[];
};

/**
 * Verifies every wrap; a rotation whose previous commitment contradicts the
 * previous version the user holds is refused as well ('chain').
 */
export async function verifyWraps(
    wraps: TeamKeyWrapRecord[],
    keys: UserKeys,
    teamId: number,
): Promise<VerifiedWraps> {
    const result: VerifiedWraps = {
        raw: new Map(),
        commitments: new Map(),
        rejected: [],
    };

    for (const wrap of wraps) {
        const verdict = await verifyWrap(wrap, keys, teamId);

        if (verdict.ok) {
            result.raw.set(wrap.key_version, verdict.raw);
            result.commitments.set(wrap.key_version, verdict.commitment);
        } else {
            result.rejected.push({
                keyVersion: wrap.key_version,
                reason: verdict.reason,
                signerId: verdict.signerId,
            });
        }
    }

    for (const wrap of wraps) {
        const previous = result.commitments.get(wrap.key_version - 1);

        if (
            wrap.prev_commitment &&
            previous !== undefined &&
            result.raw.has(wrap.key_version) &&
            !sameDigest(wrap.prev_commitment, previous)
        ) {
            wipe(result.raw.get(wrap.key_version));
            result.raw.delete(wrap.key_version);
            result.commitments.delete(wrap.key_version);
            result.rejected.push({
                keyVersion: wrap.key_version,
                reason: 'chain',
                signerId: wrap.signed_by ?? null,
            });
        }
    }

    return result;
}

/** The raw team key of one version, verified; throws ZkCryptoError. */
export async function openVerifiedTeamKeyRaw(
    wraps: TeamKeyWrapRecord[],
    keys: UserKeys,
    teamId: number,
    keyVersion: number,
): Promise<Bytes> {
    const wrap = wraps.find((w) => w.key_version === keyVersion);

    if (!wrap) {
        throw new ZkCryptoError('missing_key');
    }

    const verdict = await verifyWrap(wrap, keys, teamId);

    if (!verdict.ok) {
        throw new ZkCryptoError(
            'missing_key',
            `Wrap refused: ${verdict.reason}`,
        );
    }

    return verdict.raw;
}
