// Which DER SubjectPublicKeyInfo values a witness directory counts as keys:
// an Ed25519 key, or an ECDSA P-256 key whose point is on the curve, the
// only keys a receipt verifies under. Checked without WebCrypto, so the
// answer does not depend on the runtime. This mirrors the Python reference's
// check in python/agent_action_capsule/witness.py and
// vectors/bundle/strict/README.md.
import { onP256 } from "./p256.js";
const hex = (value) => Uint8Array.from(value.match(/../gu), (byte) => Number.parseInt(byte, 16));
const equal = (a, b) => a.length === b.length && a.every((byte, i) => byte === b[i]);
// AlgorithmIdentifier contents: id-Ed25519 with no parameters, and
// id-ecPublicKey with the named curve prime256v1.
const ED25519_ALGORITHM = hex("06032b6570");
const P256_ALGORITHM = hex("06072a8648ce3d020106082a8648ce3d030107");
/** One DER TLV at `at`: its tag, contents and end, or undefined. */
function element(der, at) {
    const tag = der[at], first = der[at + 1];
    if (tag === undefined || first === undefined)
        return undefined;
    let length = first, start = at + 2;
    if (first & 0x80) {
        const width = first & 0x7f;
        // DER: the long form only for 128 or more, with no leading zero byte.
        if (width === 0 || width > 3 || der[start] === 0)
            return undefined;
        length = 0;
        for (let i = 0; i < width; i += 1)
            length = length * 256 + (der[start + i] ?? 0);
        if (length < 128)
            return undefined;
        start += width;
    }
    const end = start + length;
    return end <= der.length
        ? { tag, body: der.subarray(start, end), end }
        : undefined;
}
/**
 * Whether a witness directory counts `der` as a key: a DER
 * SubjectPublicKeyInfo of an Ed25519 key (any 32 bytes), or of an ECDSA
 * P-256 key whose point is on the curve. Any other key (RSA, secp256k1,
 * P-384, an unknown algorithm) or malformed bytes do not count.
 */
export function directoryKeyCounts(der) {
    const outer = element(der, 0);
    if (outer?.tag !== 0x30 || outer.end !== der.length)
        return false;
    const algorithm = element(outer.body, 0);
    if (algorithm?.tag !== 0x30)
        return false;
    const key = element(outer.body, algorithm.end);
    if (key?.tag !== 0x03 || key.end !== outer.body.length || key.body[0] !== 0)
        return false;
    const bits = key.body.subarray(1);
    if (equal(algorithm.body, ED25519_ALGORITHM))
        return bits.length === 32;
    return equal(algorithm.body, P256_ALGORITHM) && onP256(bits);
}
//# sourceMappingURL=spki.js.map