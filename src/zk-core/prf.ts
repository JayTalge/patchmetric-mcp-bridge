/**
 * Passkey unlock via the WebAuthn PRF extension: the authenticator computes
 * HMAC(credential secret, salt) and returns it to the page; the output never
 * goes to the server. The salt (32 random bytes per passkey method) is
 * stored server-side next to the wrapped private key.
 *
 * The assertion is used locally only (no server login), so the challenge is
 * random and not verified by the server. Browsers or authenticators without
 * PRF return no result — the option is then simply not offered.
 */
import type { Bytes } from './encoding';
import { copyBytes, fromBase64Url, randomBytes, toBase64Url } from './encoding';

type PrfValues = { first: BufferSource; second?: BufferSource };

type PrfInputs = {
    prf: {
        eval?: PrfValues;
        evalByCredential?: Record<string, PrfValues>;
    };
};

type PrfOutputs = {
    prf?: { enabled?: boolean; results?: { first?: ArrayBuffer } };
};

export type PrfResult = {
    /** base64url of the credential's raw id. */
    credentialId: string;
    output: Bytes;
};

export function webAuthnAvailable(): boolean {
    return (
        typeof window !== 'undefined' &&
        typeof window.PublicKeyCredential !== 'undefined' &&
        typeof navigator.credentials?.get === 'function'
    );
}

/**
 * Best-effort capability check. `getClientCapabilities` (WebAuthn L3) is
 * not everywhere; without it we only know after a real assertion.
 */
export async function prfMaybeSupported(): Promise<boolean> {
    if (!webAuthnAvailable()) {
        return false;
    }

    const pkc = window.PublicKeyCredential as unknown as {
        getClientCapabilities?: () => Promise<Record<string, boolean>>;
    };

    if (typeof pkc.getClientCapabilities !== 'function') {
        return true;
    }

    try {
        const capabilities = await pkc.getClientCapabilities();

        return capabilities['extension:prf'] !== false;
    } catch {
        return true;
    }
}

/**
 * Runs a WebAuthn assertion with PRF. With `salts` (credentialId → salt) the
 * user may only pick one of those passkeys; without, any passkey of this
 * site, evaluated with `defaultSalt`. Returns null when the browser or the
 * chosen authenticator gave no PRF output.
 */
export async function evaluatePrf(options: {
    salts?: Record<string, Uint8Array>;
    defaultSalt?: Uint8Array;
}): Promise<PrfResult | null> {
    const salts = options.salts ?? {};
    const ids = Object.keys(salts);
    const prf: PrfInputs['prf'] = {};

    if (options.defaultSalt) {
        prf.eval = { first: copyBytes(options.defaultSalt) };
    }

    if (ids.length > 0) {
        prf.evalByCredential = Object.fromEntries(
            ids.map((id) => [id, { first: copyBytes(salts[id]) }]),
        );
    }

    const credential = (await navigator.credentials.get({
        publicKey: {
            challenge: randomBytes(32),
            userVerification: 'required',
            timeout: 120_000,
            allowCredentials: ids.map((id) => ({
                type: 'public-key',
                id: fromBase64Url(id),
            })),
            extensions: { prf } as AuthenticationExtensionsClientInputs &
                PrfInputs,
        },
    })) as PublicKeyCredential | null;

    if (!credential) {
        return null;
    }

    const first = (credential.getClientExtensionResults() as PrfOutputs).prf
        ?.results?.first;

    if (!first) {
        return null;
    }

    return {
        credentialId: toBase64Url(new Uint8Array(credential.rawId)),
        output: copyBytes(first),
    };
}
