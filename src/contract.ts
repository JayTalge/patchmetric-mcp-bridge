/**
 * Adapter to the PatchMetric MCP server's zero-knowledge contract. Every
 * assumption about server shapes lives here, so a change on the server side
 * is a change in this file only.
 *
 * - get_zk_keyring {team?} → Keyring (the calling user's key bundle and team
 *   key wraps, see parseKeyring()). Only on connections marked as "Lokale
 *   MCP-Brücke"; otherwise not listed (see LOCAL_BRIDGE_HINT).
 * - Encrypted records anywhere in a tool result: an object with
 *   `encrypted: true`, `short_name` and `zk: {team_id, key_version, payload,
 *   record_type, record_id, field}` (see encryptedRecord()).
 * - Writes of zero-knowledge teams: `zk_payload` (+ `uuid` on create) and
 *   `name` = the short name the server may see.
 */
import type {
    KeyBundle,
    MethodBundle,
    SealedSigningKey,
    SealedTrustStore,
    TeamKeyWrapRecord,
} from './zk';

export const KEYRING_TOOL = 'get_zk_keyring';

/**
 * The server lists and answers KEYRING_TOOL only on connections the user
 * marked as "Lokale MCP-Brücke" (Settings → AI agents). Without it the
 * bridge cannot decrypt or encrypt; this tells the model what to ask for.
 */
export const LOCAL_BRIDGE_HINT =
    'Hinweis der lokalen PatchMetric-Bridge: Diese Verbindung ist in PatchMetric nicht als „Lokale MCP-Brücke“ freigegeben, deshalb kann die Bridge in Ende-zu-Ende-verschlüsselten Teams Namen, Notizen, Adressen und Ports weder entschlüsseln noch verschlüsseln. Sag dem Nutzer: In PatchMetric unter Einstellungen → KI-Agenten bei genau dieser Verbindung „Lokale MCP-Brücke“ einschalten und danach die Bridge (bzw. den KI-Client) neu starten. Nur für die Bridge auf dem eigenen Rechner – nie für Connectoren wie claude.ai oder ChatGPT.';

/** Does a tool result carry ciphertexts (an encrypted record anywhere)? */
export function containsEncrypted(data: unknown, depth = 0): boolean {
    if (depth > 20) {
        return false;
    }

    if (Array.isArray(data)) {
        return data.some((item) => containsEncrypted(item, depth + 1));
    }

    if (!isObject(data)) {
        return false;
    }

    return (
        (isObject(data.zk) && typeof data.zk.payload === 'string') ||
        Object.values(data).some((value) => containsEncrypted(value, depth + 1))
    );
}

/** Tools whose arguments the bridge encrypts in zero-knowledge teams. */
export const ASSET_WRITE_TOOLS = ['create_asset', 'update_asset'] as const;
export const DEVICE_WRITE_TOOLS = ['create_device', 'update_device'] as const;
export const READ_ASSET_TOOL = 'get_asset';
export const LIST_ASSETS_TOOL = 'list_assets';

/** Bridge-side argument: the plain name the server may see. */
export const SHORT_NAME_ARG = 'short_name';
/** Remote arguments the bridge fills itself (hidden from the model). */
export const REMOTE_ONLY_ARGS = ['zk_payload', 'uuid'] as const;
/** Asset fields that travel inside the ciphertext. */
export const SECRET_FIELDS = ['name', 'notes', 'addresses', 'ports'] as const;

export const RECORD_ASSET = 'asset';
export const RECORD_GROUP = 'asset_group';
export const FIELD_ASSET = 'inventory';
export const FIELD_GROUP = 'name';

export type Keyring = {
    team: string;
    teamId: number;
    userId: number;
    enabled: boolean;
    /** current key version (encrypting); null: no team key yet */
    keyVersion: number | null;
    /** null: the user has not set up end-to-end encryption */
    bundle: KeyBundle | null;
    fingerprint: string | null;
    /** with signature, signer and key commitment (signed wraps) */
    wraps: TeamKeyWrapRecord[];
};

const isObject = (value: unknown): value is Record<string, unknown> =>
    typeof value === 'object' && value !== null && !Array.isArray(value);

const isInt = (value: unknown): value is number =>
    typeof value === 'number' && Number.isSafeInteger(value);

const str = (value: unknown): string | null =>
    typeof value === 'string' ? value : null;

const optStr = (value: unknown): string | null | undefined =>
    typeof value === 'string' ? value : value === null ? null : undefined;

function parseSigningKey(raw: unknown): SealedSigningKey | null {
    return isObject(raw) &&
        typeof raw.iv === 'string' &&
        typeof raw.ciphertext === 'string'
        ? { iv: raw.iv, ciphertext: raw.ciphertext }
        : null;
}

function parseTrustStore(raw: unknown): SealedTrustStore | null {
    return isObject(raw) &&
        isInt(raw.counter) &&
        typeof raw.iv === 'string' &&
        typeof raw.ciphertext === 'string'
        ? { counter: raw.counter, iv: raw.iv, ciphertext: raw.ciphertext }
        : null;
}

function parseMethods(raw: unknown): MethodBundle[] {
    if (!Array.isArray(raw)) {
        return [];
    }

    return raw.filter(isObject).flatMap((m): MethodBundle[] => {
        const method = m.method;

        if (
            (method !== 'passphrase' &&
                method !== 'recovery' &&
                method !== 'passkey') ||
            typeof m.iv !== 'string' ||
            typeof m.ciphertext !== 'string'
        ) {
            return [];
        }

        return [
            {
                id: isInt(m.id) ? m.id : 0,
                method,
                label: str(m.label),
                kdf_salt: str(m.kdf_salt),
                kdf_iterations: isInt(m.kdf_iterations)
                    ? m.kdf_iterations
                    : null,
                prf_salt: str(m.prf_salt),
                credential_id: str(m.credential_id),
                iv: m.iv,
                ciphertext: m.ciphertext,
                created_at: str(m.created_at),
            },
        ];
    });
}

/**
 * Accepts the flat shape agreed with the server ({team, team_id, user_id,
 * enabled, key_version, public_key, fingerprint, methods, wraps}) and the
 * nested one of the web endpoints ({key: KeyBundle, team_key: TeamKeyState}).
 */
export function parseKeyring(data: unknown): Keyring | null {
    if (!isObject(data)) {
        return null;
    }

    const key = isObject(data.key) ? data.key : data;
    const teamKey = isObject(data.team_key) ? data.team_key : data;
    const teamId = isInt(data.team_id) ? data.team_id : teamKey.team_id;
    const userId = data.user_id;

    if (!isInt(teamId) || !isInt(userId) || typeof data.team !== 'string') {
        return null;
    }

    const publicKey = str(key.public_key);
    const wraps = Array.isArray(teamKey.wraps)
        ? teamKey.wraps.filter(isObject).flatMap((w) =>
              isInt(w.key_version) &&
              typeof w.ephemeral_public_key === 'string' &&
              typeof w.iv === 'string' &&
              typeof w.ciphertext === 'string'
                  ? [
                        {
                            key_version: w.key_version,
                            ephemeral_public_key: w.ephemeral_public_key,
                            iv: w.iv,
                            ciphertext: w.ciphertext,
                            signature: optStr(w.signature),
                            signed_by: isInt(w.signed_by) ? w.signed_by : null,
                            key_commitment: optStr(w.key_commitment),
                            prev_commitment: optStr(w.prev_commitment),
                        },
                    ]
                  : [],
          )
        : [];
    const keyVersion = isInt(data.key_version)
        ? data.key_version
        : isInt(teamKey.key_version)
          ? teamKey.key_version
          : null;

    return {
        team: data.team,
        teamId,
        userId,
        enabled: data.enabled === true,
        keyVersion,
        bundle:
            publicKey === null
                ? null
                : {
                      public_key: publicKey,
                      created_at: str(key.created_at),
                      methods: parseMethods(key.methods),
                      signing_public_key: str(key.signing_public_key),
                      signing_key: parseSigningKey(key.signing_key),
                      trust_store: parseTrustStore(key.trust_store),
                  },
        fingerprint: str(data.fingerprint),
        wraps,
    };
}

export type EncryptedRecord = {
    teamId: number;
    keyVersion: number;
    payload: string;
    recordType: typeof RECORD_ASSET | typeof RECORD_GROUP;
    recordId: string;
};

/**
 * The encrypted part of a result object, or null when the object carries
 * none. A record whose metadata contradicts itself (uuid vs. record_id,
 * unknown record type or field) is reported as 'invalid'.
 */
export function encryptedRecord(
    value: Record<string, unknown>,
    parentKey: string | null,
): EncryptedRecord | 'invalid' | null {
    const zk = value.zk;

    if (!isObject(zk) || typeof zk.payload !== 'string') {
        return null;
    }

    const uuid = str(value.uuid);
    const recordId = str(zk.record_id) ?? uuid;
    const recordType =
        str(zk.record_type) ??
        (parentKey === 'groups' ? RECORD_GROUP : RECORD_ASSET);
    const field = str(zk.field);

    if (
        !isInt(zk.team_id) ||
        !isInt(zk.key_version) ||
        recordId === null ||
        (uuid !== null && uuid !== recordId) ||
        (recordType !== RECORD_ASSET && recordType !== RECORD_GROUP) ||
        (field !== null &&
            field !== (recordType === RECORD_ASSET ? FIELD_ASSET : FIELD_GROUP))
    ) {
        return 'invalid';
    }

    return {
        teamId: zk.team_id,
        keyVersion: zk.key_version,
        payload: zk.payload,
        recordType,
        recordId,
    };
}

/** Team slug a result (or nested object) belongs to, if it says so. */
export function teamHint(
    value: Record<string, unknown>,
    parentKey: string | null,
): string | null {
    if (typeof value.team === 'string') {
        return value.team;
    }

    // get_context: teams[] entries carry their slug.
    if (parentKey === 'teams' && typeof value.slug === 'string') {
        return value.slug;
    }

    return null;
}

/** The asset object inside get_asset / create / update results. */
export function assetOf(structured: unknown): Record<string, unknown> | null {
    if (!isObject(structured)) {
        return null;
    }

    return isObject(structured.asset) ? structured.asset : null;
}

export { isObject };
