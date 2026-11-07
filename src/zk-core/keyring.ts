/**
 * In-memory keyring: the unlocked private key and team keys live only in
 * this module (never in localStorage/sessionStorage/IndexedDB, never sent
 * anywhere). Closing or reloading the tab drops them; lock() drops them
 * explicitly (logout, "Sperren" button, user switch).
 *
 * All CryptoKeys in here are non-extractable: page code can use them while
 * unlocked but cannot read the raw key bytes back out.
 */

import type { TrustStore } from './signing';
import type { TrustStatus, UserKeys } from './user-keys';

type State = {
    keys: UserKeys | null;
    /** `${teamId}:${keyVersion}` → AES-GCM team key */
    teamKeys: Map<string, CryptoKey>;
};

export type KeyringSnapshot = {
    unlocked: boolean;
    userId: number | null;
    /** state of the trust store (warnings: missing, rollback, invalid) */
    trustStatus: TrustStatus | null;
    /** Bumped on every change, for React re-renders. */
    revision: number;
};

let state: State = { keys: null, teamKeys: new Map() };
let snapshot: KeyringSnapshot = {
    unlocked: false,
    userId: null,
    trustStatus: null,
    revision: 0,
};
const listeners = new Set<() => void>();

function emit(): void {
    snapshot = {
        unlocked: state.keys !== null,
        userId: state.keys?.userId ?? null,
        trustStatus: state.keys?.trustStatus ?? null,
        revision: snapshot.revision + 1,
    };
    listeners.forEach((listener) => listener());
}

export function subscribe(listener: () => void): () => void {
    listeners.add(listener);

    return () => listeners.delete(listener);
}

export function getSnapshot(): KeyringSnapshot {
    return snapshot;
}

export function unlock(keys: UserKeys): void {
    state = { keys, teamKeys: new Map() };
    emit();
}

export function lock(): void {
    if (state.keys === null && state.teamKeys.size === 0) {
        return;
    }

    state = { keys: null, teamKeys: new Map() };
    emit();
}

/** The private key, only for the user it was unlocked for. */
export function privateKeyFor(userId: number): CryptoKey | null {
    return state.keys?.userId === userId ? state.keys.privateKey : null;
}

/** Private, signing and trust store keys of the unlocked user. */
export function userKeysFor(userId: number): UserKeys | null {
    return state.keys?.userId === userId ? state.keys : null;
}

/** A trust store the server accepted (after comparing a fingerprint). */
export function setTrust(userId: number, trust: TrustStore): void {
    if (state.keys?.userId !== userId) {
        return;
    }

    state.keys = { ...state.keys, trust, trustStatus: 'ok' };
    emit();
}

export function setTeamKey(
    teamId: number,
    keyVersion: number,
    key: CryptoKey,
): void {
    if (state.keys === null) {
        return;
    }

    state.teamKeys.set(`${teamId}:${keyVersion}`, key);
    emit();
}

export function teamKey(teamId: number, keyVersion: number): CryptoKey | null {
    return state.teamKeys.get(`${teamId}:${keyVersion}`) ?? null;
}

export function hasTeamKey(teamId: number, keyVersion: number): boolean {
    return state.teamKeys.has(`${teamId}:${keyVersion}`);
}

// A page restored from the back/forward cache must not come back unlocked.
if (typeof window !== 'undefined') {
    window.addEventListener('pagehide', () => lock());
}
