/**
 * Test helpers (Vitest only, never imported by app code): users with an
 * ECDH and a signing key pair without the slow PBKDF2 setup, and team key
 * states as the endpoint returns them.
 */
import { generateUserKeyPair, importPrivateKey } from './crypto';
import { wipe } from './encoding';
import type { MemberKeys } from './signing';
import {
    createSigningKey,
    deriveUserSecrets,
    emptyTrustStore,
    userKeyHash,
    withTrusted,
} from './signing';
import type { TeamKeyState, TeamKeyWrapRecord } from './types';
import type { UserKeys } from './user-keys';
import type { SignedWrap } from './vault';

export async function makeTestUser(userId: number): Promise<UserKeys> {
    const pair = await generateUserKeyPair();

    try {
        const secrets = await deriveUserSecrets(pair.privateKeyPkcs8, userId);
        const signing = await createSigningKey(secrets, userId);

        return {
            userId,
            publicKey: pair.publicKey,
            privateKey: await importPrivateKey(
                pair.privateKeyPkcs8,
                pair.publicKey,
            ),
            signing: signing.pair,
            keyHash: await userKeyHash(pair.publicKey, signing.pair.publicKey),
            trustKey: secrets.trustKey,
            trust: emptyTrustStore(1),
            trustStatus: 'ok',
        };
    } finally {
        wipe(pair.privateKeyPkcs8);
    }
}

export const memberKeysOf = (keys: UserKeys): MemberKeys => ({
    userId: keys.userId,
    publicKey: keys.publicKey,
    signingPublicKey: keys.signing.publicKey,
});

/** `keys` with `others` in the trust store (fingerprints compared). */
export function trusting(keys: UserKeys, ...others: UserKeys[]): UserKeys {
    return {
        ...keys,
        trust: others.reduce(
            (store, other) => withTrusted(store, memberKeysOf(other)),
            keys.trust,
        ),
    };
}

/** A stored wrap record (what GET team-key returns) from a signed wrap. */
export function wrapRecord(
    keyVersion: number,
    wrap: SignedWrap,
    signedBy: number,
): TeamKeyWrapRecord {
    return { key_version: keyVersion, signed_by: signedBy, ...wrap };
}

export function teamState(
    teamId: number,
    keyVersion: number,
    wraps: TeamKeyWrapRecord[],
): TeamKeyState {
    return {
        team_id: teamId,
        key_version: keyVersion,
        enabled_at: null,
        can_manage: true,
        rotation_due_at: null,
        wraps,
    };
}
