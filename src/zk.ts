/**
 * The one zero-knowledge implementation: the browser modules under
 * src/zk-core, bundled into the bridge by esbuild. Nothing here
 * re-implements crypto; it only re-exports what the bridge needs.
 * Node >= 20 provides WebCrypto as globalThis.crypto.
 */
export {
    decryptField,
    fieldKeyVersion,
    importTeamKey,
    publicKeyFingerprint,
    unwrapTeamKey,
    ZkCryptoError,
} from './zk-core/crypto';
export { wipe } from './zk-core/encoding';
export { userFingerprint } from './zk-core/signing';
export type {
    SealedTrustStore,
    SealedSigningKey,
} from './zk-core/signing';
export type {
    TrustStatus,
    UserKeys,
    WrapRejection,
} from './zk-core/user-keys';
export { verifyWraps } from './zk-core/user-keys';
export {
    decryptGroupName,
    encryptGroupName,
} from './zk-core/groups';
export type { AssetSecret } from './zk-core/inventory';
export {
    decryptAssetSecret,
    encryptAssetSecret,
    MAX_NAME_LENGTH,
    prepareAssetSecret,
} from './zk-core/inventory';
export { RecoveryKeyError } from './zk-core/recovery';
export type {
    KeyBundle,
    MethodBundle,
    TeamKeyWrapRecord,
} from './zk-core/types';
export type { UnlockSecret } from './zk-core/vault';
export { openUserKeys } from './zk-core/vault';
