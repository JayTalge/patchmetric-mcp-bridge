/**
 * Transform layer: decrypts encrypted records in tool results and builds
 * the ciphertext for tool arguments. Works on plain JSON values; the key
 * lookup is injected (KeySource) so it is testable without a server.
 */
import type { EncryptedRecord } from './contract';
import { encryptedRecord, isObject, RECORD_ASSET, teamHint } from './contract';
import type { TeamKeys } from './keys';
import { BridgeError } from './keys';
import { clean, untrusted } from './text';
import type { AssetSecret } from './zk';
import {
    decryptAssetSecret,
    decryptGroupName,
    encryptAssetSecret,
    prepareAssetSecret,
    ZkCryptoError,
} from './zk';

export interface KeySource {
    forTeam(team: string | null): Promise<TeamKeys | null>;
    forTeamId(teamId: number, hint: string | null): Promise<TeamKeys>;
}

/** German texts for the i18n keys prepareAssetSecret() reports. */
const SECRET_ERRORS: Record<string, string> = {
    'Enter a name.': 'Gib einen Namen an.',
    'The name is too long.': 'Der Name ist zu lang (höchstens 255 Zeichen).',
    'The notes are too long.':
        'Die Notizen sind zu lang (höchstens 5000 Zeichen).',
    'Enter a domain or an IP address without protocol, port or path.':
        'Gib eine Domain oder IP-Adresse ohne Protokoll, Port oder Pfad an.',
    'Too many addresses.': 'Zu viele Adressen (höchstens 20).',
    'Enter a port (1–65535), optionally with /tcp or /udp and a short label, e.g. 443/tcp https.':
        'Gib einen Port (1–65535) an, optional mit /tcp oder /udp und kurzer Bezeichnung, z. B. „443/tcp https“.',
    'Too many ports.': 'Zu viele Ports (höchstens 50).',
};

export function decryptErrorText(error: unknown): string {
    if (error instanceof BridgeError) {
        return error.message;
    }

    if (error instanceof ZkCryptoError && error.reason === 'missing_key') {
        return 'Kein Schlüssel für diese Schlüsselversion – dir wurde der Team-Schlüssel noch nicht freigegeben.';
    }

    return 'Entschlüsselung fehlgeschlagen (Daten beschädigt oder nicht für dieses Team).';
}

async function decryptRecord(
    value: Record<string, unknown>,
    record: EncryptedRecord,
    keys: KeySource,
    hint: string | null,
): Promise<Record<string, unknown>> {
    const out: Record<string, unknown> = { ...value };
    delete out.zk;
    out.short_name =
        typeof value.short_name === 'string' ? value.short_name : value.name;
    out.encrypted = true;

    try {
        const team = await keys.forTeamId(record.teamId, hint);
        const ctx = { teamId: record.teamId, uuid: record.recordId };

        if (record.recordType === RECORD_ASSET) {
            const secret = await decryptAssetSecret(
                record.payload,
                team.keyFor,
                ctx,
            );
            out.name = clean(secret.name);

            if ('notes' in value) {
                out.notes = untrusted(secret.notes);
            }

            if ('addresses' in value) {
                out.addresses = secret.addresses.map(clean);
            }

            if ('ports' in value) {
                out.ports = secret.ports.map(clean);
            }
        } else {
            out.name = clean(
                await decryptGroupName(record.payload, team.keyFor, ctx),
            );
        }

        out.decrypted = true;
    } catch (error) {
        out.decrypted = false;
        out.decrypt_error = decryptErrorText(error);
    }

    return out;
}

/**
 * Walks a tool result and replaces every encrypted record by its plaintext
 * (name, notes, addresses, ports; the short name stays as short_name).
 */
export async function decryptResult(
    value: unknown,
    keys: KeySource,
    parentKey: string | null = null,
    hint: string | null = null,
): Promise<unknown> {
    if (Array.isArray(value)) {
        return Promise.all(
            value.map((item) => decryptResult(item, keys, parentKey, hint)),
        );
    }

    if (!isObject(value)) {
        return value;
    }

    const team = teamHint(value, parentKey) ?? hint;
    const walked: Record<string, unknown> = {};

    for (const [key, child] of Object.entries(value)) {
        walked[key] =
            key === 'zk' ? child : await decryptResult(child, keys, key, team);
    }

    const record = encryptedRecord(walked, parentKey);

    if (record === null) {
        return walked;
    }

    if (record === 'invalid') {
        const out: Record<string, unknown> = {
            ...walked,
            decrypted: false,
            decrypt_error: 'Unbekanntes Format der verschlüsselten Daten.',
        };
        delete out.zk;

        return out;
    }

    return decryptRecord(walked, record, keys, team);
}

/** The plaintext of an asset object from get_asset (null: not decryptable). */
export async function assetSecretOf(
    asset: Record<string, unknown>,
    keys: KeySource,
): Promise<AssetSecret | null> {
    const record = encryptedRecord(asset, null);

    if (record === 'invalid' || record?.recordType !== RECORD_ASSET) {
        return null;
    }

    const team = await keys.forTeamId(record.teamId, null);

    return decryptAssetSecret(record.payload, team.keyFor, {
        teamId: record.teamId,
        uuid: record.recordId,
    });
}

export type SecretInput = {
    name: string;
    notes: string | null;
    addresses: string[];
    ports: string[];
};

/**
 * Validates like the web form (src/zk-core/inventory.ts) and
 * encrypts for the team's current key version. Throws BridgeError with a
 * German message the model can act on.
 */
export async function encryptSecret(
    input: SecretInput,
    team: TeamKeys,
    uuid: string,
): Promise<string> {
    const { secret, errors } = prepareAssetSecret({
        name: input.name,
        notes: input.notes ?? '',
        addresses: input.addresses,
        ports: input.ports,
    });
    const messages = Object.entries(errors).map(
        ([field, key]) => `„${field}“: ${SECRET_ERRORS[key] ?? key}`,
    );

    if (messages.length > 0) {
        throw new BridgeError(`Ungültige Eingabe – ${messages.join(' ')}`);
    }

    const key = team.keyVersion === null ? null : team.keyFor(team.keyVersion);

    if (team.keyVersion === null || key === null) {
        throw new BridgeError(
            'Dir fehlt der aktuelle Team-Schlüssel. Ein Owner oder Admin muss ihn dir in PatchMetric freigeben.',
        );
    }

    return encryptAssetSecret(secret, key, team.keyVersion, {
        teamId: team.teamId,
        uuid,
    });
}

export const stringList = (value: unknown): string[] | null =>
    Array.isArray(value) && value.every((v) => typeof v === 'string')
        ? value
        : null;
