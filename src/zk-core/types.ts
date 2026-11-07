/**
 * Shapes of the zero-knowledge key endpoints (KeyBundle, TeamKeyState, wraps).
 * Kept free of browser and Wayfinder imports so the local MCP bridge
 * (packages/mcp-bridge) can bundle vault.ts in Node; api.ts re-exports them.
 */
import type { UnlockMethod } from './crypto';

export type MethodBundle = {
    id: number;
    method: UnlockMethod;
    label: string | null;
    kdf_salt: string | null;
    kdf_iterations: number | null;
    prf_salt: string | null;
    credential_id: string | null;
    iv: string;
    ciphertext: string;
    created_at: string | null;
};

export type KeyBundle = {
    public_key: string;
    created_at: string | null;
    methods: MethodBundle[];
    /** ECDSA P-256 SPKI; null: created before signed wraps, made on unlock */
    signing_public_key?: string | null;
    /** the signing private key under a key derived from the ECDH key */
    signing_key?: { iv: string; ciphertext: string } | null;
    /** fingerprints this user compared (signing.ts); null: none stored */
    trust_store?: SealedTrustStoreShape | null;
    /** unsigned team key wraps of this user (from before signed wraps) */
    unsigned_wraps?: { team_id: number; key_version: number }[];
};

export type SealedTrustStoreShape = {
    counter: number;
    iv: string;
    ciphertext: string;
};

/** A team key wrap as stored for its recipient, with its signature. */
export type TeamKeyWrapRecord = {
    key_version: number;
    ephemeral_public_key: string;
    iv: string;
    ciphertext: string;
    /** base64 ECDSA signature over the wrap statement; null: unsigned */
    signature?: string | null;
    signed_by?: number | null;
    /** base64 SHA-256 key commitment */
    key_commitment?: string | null;
    prev_commitment?: string | null;
};

/** Public keys of someone who signed one of the user's wraps. */
export type WrapSigner = {
    user_id: number;
    name: string;
    public_key: string | null;
    signing_public_key: string | null;
};

export type TeamKeyState = {
    team_id: number;
    key_version: number | null;
    enabled_at: string | null;
    can_manage: boolean;
    /** owners/admins: a member who knew the key lost access — rotate */
    rotation_due_at: string | null;
    wraps: TeamKeyWrapRecord[];
    /** owners, admins and others who signed the user's wraps */
    signers?: WrapSigner[];
};

export type PassphraseWrap = {
    kdf_salt: string;
    kdf_iterations: number;
    iv: string;
    ciphertext: string;
};

export type PasskeyWrap = {
    prf_salt: string;
    credential_id: string;
    label: string | null;
    iv: string;
    ciphertext: string;
};
