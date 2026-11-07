/**
 * Encrypted group names of zero-knowledge teams (stage 3). The real name
 * travels as asset_groups.zk_payload, AAD bound to team, group uuid and the
 * field "name"; asset_groups.name holds the server-visible short name.
 */
import { decryptField, encryptField, ZkCryptoError } from './crypto';

export const GROUP_RECORD_TYPE = 'asset_group';
export const GROUP_FIELD = 'name';
export const MAX_GROUP_NAME_LENGTH = 100;

export function encryptGroupName(
    name: string,
    teamKey: CryptoKey,
    keyVersion: number,
    ctx: { teamId: number; uuid: string },
): Promise<string> {
    return encryptField(name, teamKey, keyVersion, {
        teamId: ctx.teamId,
        recordType: GROUP_RECORD_TYPE,
        recordId: ctx.uuid,
        field: GROUP_FIELD,
    });
}

export async function decryptGroupName(
    payload: string,
    keyFor: (keyVersion: number) => CryptoKey | null | undefined,
    ctx: { teamId: number; uuid: string },
): Promise<string> {
    const name = await decryptField(payload, keyFor, {
        teamId: ctx.teamId,
        recordType: GROUP_RECORD_TYPE,
        recordId: ctx.uuid,
        field: GROUP_FIELD,
    });

    if (name.trim() === '' || [...name].length > MAX_GROUP_NAME_LENGTH) {
        throw new ZkCryptoError('format');
    }

    return name;
}
