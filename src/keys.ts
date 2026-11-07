/**
 * In-memory key store of the bridge: the unlocked private key, the signing
 * key, the trust store and the team keys live only in this process (never
 * on disk, never in a log, never sent anywhere). All CryptoKeys are
 * non-extractable.
 *
 * Team key wraps are verified exactly like in the browser
 * (src/zk-core/user-keys.ts): only wraps signed by the user or by a
 * member in the user's trust store, whose key matches the signed
 * commitment, are used. A refused wrap yields no key for its version and a
 * German error naming why — never a silent fallback.
 */
import type { Keyring } from './contract';
import type { TrustStatus, UnlockSecret, UserKeys, WrapRejection } from './zk';
import {
    importTeamKey,
    openUserKeys,
    publicKeyFingerprint,
    userFingerprint,
    verifyWraps,
    wipe,
    ZkCryptoError,
} from './zk';

/**
 * Tries secrets until verify() accepts one (verify returns null) or gives
 * up by throwing. Gets the fingerprint of the key it unlocks, for display.
 */
export type Unlocker = (request: {
    fingerprint: string;
    methods: ('passphrase' | 'recovery')[];
    verify: (secret: UnlockSecret) => Promise<string | null>;
}) => Promise<void>;

export type TeamKeys = {
    team: string;
    teamId: number;
    enabled: boolean;
    keyVersion: number | null;
    /**
     * The team key of a version; null when the user holds none. Throws a
     * BridgeError when the user's wrap of that version was refused.
     */
    keyFor: (version: number) => CryptoKey | null;
};

export class BridgeError extends Error {
    constructor(message: string) {
        super(message);
        this.name = 'BridgeError';
    }
}

type Entry = {
    at: number;
    keyring: Keyring;
    keys: Map<number, CryptoKey>;
    rejected: Map<number, WrapRejection>;
};

const TTL_MS = 5 * 60 * 1000;

const SECURITY_PAGE = 'PatchMetric → Einstellungen → Sicherheit';

/** Why the wrap of a key version is not used, in German. */
export function rejectionText(
    version: number,
    reason: WrapRejection,
    trustStatus: TrustStatus,
): string {
    const prefix = `Der Teamschlüssel (Version ${version}) wird nicht verwendet:`;

    switch (reason) {
        case 'legacy':
            return `${prefix} Er stammt aus der Zeit vor signierten Teamschlüsseln. Bestätige ihn einmal im Browser (${SECURITY_PAGE}) und versuche es dann erneut.`;
        case 'unsigned':
            return `${prefix} Er ist nicht signiert. Bitte einen Owner oder Admin, den Teamschlüssel zu rotieren.`;
        case 'untrusted':
            return `${prefix} Er wurde von einem Mitglied freigegeben, dessen Fingerabdruck du noch nicht verglichen hast. Vergleiche ihn im Browser (${SECURITY_PAGE}); bis dahin verwendet die Bridge ihn nicht.${
                trustStatus === 'ok' || trustStatus === 'new'
                    ? ''
                    : ' Achtung: Deine Liste verglichener Fingerabdrücke fehlt oder ist nicht lesbar – vergleiche die Fingerabdrücke erneut.'
            }`;
        default:
            return `${prefix} Er passt nicht zu seiner Signatur – die gespeicherten Daten wurden möglicherweise manipuliert. Bitte einen Owner oder Admin, den Teamschlüssel zu rotieren, und wende dich an den Support.`;
    }
}

export class KeyStore {
    private user: UserKeys | null = null;
    private unlocking: Promise<void> | null = null;
    private bySlug = new Map<string, Entry>();
    private byId = new Map<number, Entry>();
    private pending = new Map<string, Promise<Entry | null>>();

    constructor(
        private readonly fetchKeyring: (
            team: string | null,
        ) => Promise<Keyring | null>,
        private readonly unlocker: Unlocker,
        private readonly now: () => number = Date.now,
    ) {}

    get unlocked(): boolean {
        return this.user !== null;
    }

    /** Drops every cached keyring (keys stay unlocked). */
    invalidate(): void {
        this.bySlug.clear();
        this.byId.clear();
    }

    lock(): void {
        this.user = null;
        this.invalidate();
    }

    /**
     * The team's keys. A team without end-to-end encryption needs no
     * unlock; an encrypted one unlocks the private key on first use.
     * Null when the server offers no keyring (old server, no access).
     */
    async forTeam(team: string | null): Promise<TeamKeys | null> {
        const entry = await this.entry(team);

        return entry ? this.view(entry) : null;
    }

    /** Keys of a team known by id (from a ciphertext), with a slug hint. */
    async forTeamId(teamId: number, hint: string | null): Promise<TeamKeys> {
        const cached = this.byId.get(teamId);

        if (cached && this.fresh(cached)) {
            return this.view(cached);
        }

        const entry = await this.entry(hint);

        if (!entry || entry.keyring.teamId !== teamId) {
            throw new ZkCryptoError('missing_key');
        }

        return this.view(entry);
    }

    private fresh(entry: Entry): boolean {
        return this.now() - entry.at < TTL_MS;
    }

    private view(entry: Entry): TeamKeys {
        const trustStatus = this.user?.trustStatus ?? 'ok';

        return {
            team: entry.keyring.team,
            teamId: entry.keyring.teamId,
            enabled: entry.keyring.enabled,
            keyVersion: entry.keyring.keyVersion,
            keyFor: (version) => {
                const reason = entry.rejected.get(version);

                if (reason !== undefined) {
                    throw new BridgeError(
                        rejectionText(version, reason, trustStatus),
                    );
                }

                return entry.keys.get(version) ?? null;
            },
        };
    }

    private async entry(team: string | null): Promise<Entry | null> {
        const slot = team ?? '';
        const cached = this.bySlug.get(slot);

        if (cached && this.fresh(cached)) {
            return cached;
        }

        let pending = this.pending.get(slot);

        if (!pending) {
            pending = this.load(team).finally(() => this.pending.delete(slot));
            this.pending.set(slot, pending);
        }

        return pending;
    }

    private async load(team: string | null): Promise<Entry | null> {
        const keyring = await this.fetchKeyring(team);

        if (!keyring) {
            return null;
        }

        const keys = new Map<number, CryptoKey>();
        const rejected = new Map<number, WrapRejection>();

        if (keyring.enabled) {
            const user = await this.unlockFor(keyring);
            const verified = await verifyWraps(
                keyring.wraps,
                user,
                keyring.teamId,
            );

            for (const [version, raw] of verified.raw) {
                try {
                    keys.set(version, await importTeamKey(raw));
                } finally {
                    wipe(raw);
                }
            }

            for (const refusal of verified.rejected) {
                rejected.set(refusal.keyVersion, refusal.reason);
            }
        }

        const entry: Entry = { at: this.now(), keyring, keys, rejected };
        this.bySlug.set(team ?? '', entry);
        this.bySlug.set(keyring.team, entry);
        this.byId.set(keyring.teamId, entry);

        return entry;
    }

    private async unlockFor(keyring: Keyring): Promise<UserKeys> {
        const bundle = keyring.bundle;

        if (!bundle) {
            throw new BridgeError(
                'Für dein Konto ist noch keine Ende-zu-Ende-Verschlüsselung eingerichtet. Richte sie in PatchMetric unter Einstellungen → Sicherheit ein.',
            );
        }

        if (!bundle.signing_public_key || !bundle.signing_key) {
            throw new BridgeError(
                `Dein Schlüssel muss für signierte Teamschlüssel einmal aktualisiert werden: Entsperre ihn einmal im Browser (${SECURITY_PAGE}) und versuche es dann erneut.`,
            );
        }

        if (
            this.user &&
            (this.user.userId !== keyring.userId ||
                this.user.publicKey !== bundle.public_key ||
                this.user.signing.publicKey !== bundle.signing_public_key)
        ) {
            // Another account or a reset key: never mix keys.
            this.lock();
        }

        if (!this.user) {
            this.unlocking ??= this.unlock(keyring.userId, bundle).finally(
                () => (this.unlocking = null),
            );
            await this.unlocking;
        }

        if (!this.user) {
            throw new ZkCryptoError('missing_key');
        }

        return this.user;
    }

    private async unlock(
        userId: number,
        bundle: NonNullable<Keyring['bundle']>,
    ): Promise<void> {
        const methods = bundle.methods
            .map((m) => m.method)
            .filter(
                (m): m is 'passphrase' | 'recovery' =>
                    m === 'passphrase' || m === 'recovery',
            );

        if (methods.length === 0) {
            throw new BridgeError(
                'Dein Schlüssel lässt sich hier nur mit Passphrase oder Wiederherstellungsschlüssel entsperren (Passkeys gehen nur im Browser).',
            );
        }

        await this.unlocker({
            fingerprint: bundle.signing_public_key
                ? await userFingerprint(
                      bundle.public_key,
                      bundle.signing_public_key,
                  )
                : await publicKeyFingerprint(bundle.public_key),
            methods,
            verify: async (secret) => {
                try {
                    // No rollback check here: the bridge keeps no state on
                    // disk to compare the trust store counter with.
                    const { keys, migration } = await openUserKeys(
                        bundle,
                        userId,
                        secret,
                    );

                    if (migration !== null) {
                        // The bridge never writes keys; the browser does.
                        throw new ZkCryptoError('missing_key');
                    }

                    this.user = keys;

                    return null;
                } catch (error) {
                    return unlockErrorText(error);
                }
            },
        });
    }
}

export function unlockErrorText(error: unknown): string {
    if (error instanceof Error && error.name === 'RecoveryKeyError') {
        return 'Der Wiederherstellungsschlüssel ist falsch geschrieben (Prüfsumme passt nicht).';
    }

    if (error instanceof ZkCryptoError && error.reason === 'missing_key') {
        return 'Für diese Methode ist kein Schlüssel hinterlegt.';
    }

    if (error instanceof ZkCryptoError && error.reason === 'key_mismatch') {
        return 'Der Schlüssel passt nicht zum öffentlichen Schlüssel deines Kontos.';
    }

    return 'Passphrase oder Wiederherstellungsschlüssel ist falsch.';
}
