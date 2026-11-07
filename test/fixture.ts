/**
 * A zero-knowledge setup made with the repo's own browser crypto: a user
 * with passphrase + recovery wraps, signing key and trust store, a team key
 * (version 1) wrapped for and signed by them, and helpers that encrypt
 * records exactly like the web app does.
 */
import { encryptGroupName } from '../src/zk-core/groups';
import type { AssetSecret } from '../src/zk-core/inventory';
import { encryptAssetSecret } from '../src/zk-core/inventory';
import { userFingerprint } from '../src/zk-core/signing';
import {
    createInitialTeamKey,
    prepareSetup,
} from '../src/zk-core/vault';

export const TEAM_ID = 7;
export const USER_ID = 42;
export const TEAM_SLUG = 'acme';
export const PASSPHRASE = 'correct horse battery staple';

export type Fixture = Awaited<ReturnType<typeof makeFixture>>;

export async function makeFixture() {
    const setup = await prepareSetup(USER_ID, PASSPHRASE);
    const team = await createInitialTeamKey(TEAM_ID, setup.keys);

    /** get_zk_keyring result as the server sends it (flat shape). */
    const keyring = {
        team: TEAM_SLUG,
        team_id: TEAM_ID,
        user_id: USER_ID,
        enabled: true,
        key_version: 1,
        public_key: setup.payload.public_key,
        fingerprint: await userFingerprint(
            setup.payload.public_key,
            setup.payload.signing_public_key,
        ),
        methods: [
            {
                id: 1,
                method: 'passphrase',
                label: null,
                ...setup.payload.passphrase,
                prf_salt: null,
                credential_id: null,
                created_at: null,
            },
            {
                id: 2,
                method: 'recovery',
                label: null,
                kdf_salt: null,
                kdf_iterations: null,
                prf_salt: null,
                credential_id: null,
                ...setup.payload.recovery,
                created_at: null,
            },
        ],
        signing_public_key: setup.payload.signing_public_key,
        signing_key: setup.payload.signing_key,
        trust_store: setup.payload.trust_store,
        wraps: [{ key_version: 1, signed_by: USER_ID, ...team.wrap }],
    };

    const assetZk = async (secret: AssetSecret, uuid: string) => ({
        team_id: TEAM_ID,
        key_version: 1,
        payload: await encryptAssetSecret(secret, team.key, 1, {
            teamId: TEAM_ID,
            uuid,
        }),
        record_type: 'asset',
        record_id: uuid,
        field: 'inventory',
    });

    const groupZk = async (name: string, uuid: string) => ({
        team_id: TEAM_ID,
        key_version: 1,
        payload: await encryptGroupName(name, team.key, 1, {
            teamId: TEAM_ID,
            uuid,
        }),
        record_type: 'asset_group',
        record_id: uuid,
        field: 'name',
    });

    return {
        keyring,
        keys: setup.keys,
        teamKey: team.key,
        recoveryKey: setup.recoveryKeyText,
        assetZk,
        groupZk,
    };
}
