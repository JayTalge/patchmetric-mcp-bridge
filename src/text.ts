/**
 * Decrypted text on its way to the model gets the same hygiene the server
 * applies to plain text (App\Mcp\Presenters\UserText): no control, bidi,
 * zero-width or tag characters, free text framed as {"untrusted": …}.
 */
const FORBIDDEN =
    // Matching exactly these control and combining characters is the point.
    // eslint-disable-next-line no-control-regex, no-misleading-character-class
    /[\u0000-\u0008\u000B-\u001F\u007F\u202A-\u202E\u2066-\u2069\u200B\u200C\u200E\u200F\u061C\u2028\u2029\uFEFF\u{E0000}-\u{E007F}\u{E0100}-\u{E01EF}\u2060-\u2064\u00AD\u180E\u034F\uFFF9-\uFFFB\u3164\u115F\u1160\uFFA0\u2800\u17B4\u17B5\u180B-\u180D\u180F]/gu;
// Variation selectors stay only as one U+FE0E/U+FE0F after a pictograph or
// in a keycap; a zero width joiner only between two pictographs.
const VARIATION =
    /(?<![\p{Extended_Pictographic}0-9#*])[\uFE00-\uFE0F]|[\uFE00-\uFE0F](?=[\uFE00-\uFE0F])/gu;
const STRAY_JOINER =
    /(?<![\p{Extended_Pictographic}\uFE0F])\u200D|\u200D(?!\p{Extended_Pictographic})/gu;

export const NOTE_MAX = 500;

export function clean(text: string): string {
    return text
        .replace(FORBIDDEN, '')
        .replace(VARIATION, '')
        .replace(STRAY_JOINER, '');
}

export function untrusted(
    text: string | null,
    max: number = NOTE_MAX,
): { untrusted: string } | null {
    if (text === null) {
        return null;
    }

    const cleaned = clean(text);

    if (cleaned === '') {
        return null;
    }

    const chars = [...cleaned];

    return {
        untrusted:
            chars.length <= max ? cleaned : chars.slice(0, max).join('') + '…',
    };
}
