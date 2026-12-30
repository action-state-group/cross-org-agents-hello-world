// Offline verification of a COSE Receipt (RFC 9942 shape, RFC 9162 SHA-256
// inclusion proof) under one pinned key, as vectors/bundle/strict/README.md
// "COSE Receipts" states it: decoded under the receipt encoding rule of
// profile v2 §6.2.2, `vds` 1 (RFC9162_SHA256), EdDSA or ES256, and a detached
// payload. WebCrypto only, so it runs wherever SubtleCrypto does.
import { strictEd25519 } from "./ed25519-strict.js";
import { sha256Hex, ComputationFailedError, errorName, platformCall, rethrowComputationFailure, } from "./json.js";
import { MAX_NESTING_DEPTH } from "./nesting.js";
import { concat, hexToBytes, producerEnvelopeSigningBytes, } from "./producer-envelope-wire.js";
const COSE_SIGN1_TAG = 18n;
const HDR_ALG = 1n;
const HDR_CRIT = 2n;
/** Protected label of the CWT claims map (RFC 9597). */
export const HDR_CWT_CLAIMS = 15n;
const HDR_VDS = 395n;
const HDR_VDP = 396n;
const VDP_INCLUSION_PROOFS = -1n;
const VDS_RFC9162_SHA256 = 1n;
const ALG_EDDSA = -8n;
// RFC 9864 fully specified Ed25519, accepted beside -8 on receipts.
const ALG_ED25519 = -19n;
const ALG_ES256 = -7n;
/** Private-use protected label of a witness's receipt grade. */
export const HDR_GRADE = -65537n;
// Protected labels this verifier processes, for RFC 9052 crit enforcement.
const UNDERSTOOD = new Set([HDR_ALG, HDR_CRIT, HDR_VDS, HDR_CWT_CLAIMS]);
const MAX_MESSAGE_BYTES = 10 * 1024 * 1024;
const MAX_INCLUSION_PROOFS = 16;
const MAX_AUDIT_PATH = 64;
const MAX_TREE_SIZE = 1n << 62n;
/** The deepest nesting the receipt encoding rule allows (profile v2 §6.2.2). */
const MAX_RECEIPT_DEPTH = 16;
export class CborMap {
    entries;
    constructor(entries) {
        this.entries = entries;
    }
    has(key) {
        return this.entries.some(([k]) => k === key);
    }
    get(key) {
        return this.entries.find(([k]) => k === key)?.[1];
    }
}
export class CborTag {
    tag;
    value;
    constructor(tag, value) {
        this.tag = tag;
        this.value = value;
    }
}
export class CborSimple {
    value;
    constructor(value) {
        this.value = value;
    }
}
const utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
/**
 * Decode one CBOR item under the receipt encoding rule of profile v2 §6.2.2,
 * which the strict Bundle check and the anchor check share: no trailing
 * bytes, definite lengths, the shortest form of every argument, no repeated
 * map key, integers from -2^63 to 2^64 - 1, integer or text map keys, valid
 * UTF-8, no float, no simple value but false, true and null, no tag but an
 * outer 18 when `topTag`, and at most 16 levels. Map order is not checked.
 * Throws otherwise.
 */
export function decodeReceiptItem(data, topTag, shortest = true) {
    const value = decodeCbor(data, shortest);
    const walk = (item, depth) => {
        if (typeof item === "bigint" && item < -(1n << 63n))
            throw new SyntaxError("an integer below -2^63");
        if (item instanceof CborTag) {
            if (!(depth === 0 && topTag && item.tag === COSE_SIGN1_TAG))
                throw new SyntaxError("a tag other than the outer tag 18");
            walk(item.value, depth + 1);
        }
        else if (Array.isArray(item)) {
            for (const inner of item)
                walk(inner, depth + 1);
        }
        else if (item instanceof CborMap) {
            for (const [key, inner] of item.entries) {
                if (typeof key !== "bigint" && typeof key !== "string")
                    throw new SyntaxError("a map key that is not an integer or text");
                walk(key, depth + 1);
                walk(inner, depth + 1);
            }
        }
        else if (!(item === null ||
            typeof item === "boolean" ||
            typeof item === "bigint" ||
            typeof item === "string" ||
            item instanceof Uint8Array))
            throw new SyntaxError("a float or a simple value");
    };
    walk(value, 0);
    return value;
}
/**
 * Decode one CBOR item under the receipt rule of {@link decodeReceiptItem},
 * data model included, but accepting an argument in a longer form than its
 * shortest: the rule a cll-checkpoint's own octets are read under (interop
 * profile §6.2.1 step 7), where only the commitment and the proofs must be
 * deterministic.
 */
export function decodeWellFormedItem(data, topTag) {
    return decodeReceiptItem(data, topTag, false);
}
/**
 * Decode one CBOR item of a message frame, whose nesting limit is the JSON
 * one: any argument form, but definite lengths, no repeated map key and no
 * trailing bytes. Floats, tags and simple values are the caller's to judge.
 */
export function decodeFrameItem(data) {
    return decodeCbor(data, false, MAX_NESTING_DEPTH);
}
/**
 * Decode one CBOR item: definite lengths, every argument and float in its
 * shortest form, unique map keys, no trailing bytes, and at most
 * `maxDepth` levels. decodeReceiptItem adds the rest of the rule.
 */
function decodeCbor(data, shortest = true, maxDepth = MAX_RECEIPT_DEPTH) {
    let offset = 0;
    const byte = () => {
        const value = data[offset++];
        if (value === undefined)
            throw new SyntaxError("truncated CBOR");
        return value;
    };
    const take = (length) => {
        if (BigInt(offset) + length > BigInt(data.length))
            throw new SyntaxError("truncated CBOR");
        const value = data.slice(offset, offset + Number(length));
        offset += Number(length);
        return value;
    };
    const argument = (add) => {
        if (add < 24)
            return BigInt(add);
        const width = [1, 2, 4, 8][add - 24];
        if (width === undefined)
            throw new SyntaxError("indefinite or reserved CBOR length");
        let value = 0n;
        for (let i = 0; i < width; i += 1)
            value = (value << 8n) | BigInt(byte());
        if (shortest && value < [24n, 1n << 8n, 1n << 16n, 1n << 32n][add - 24])
            throw new SyntaxError("CBOR argument is not in its shortest form");
        return value;
    };
    const item = (depth) => {
        if (depth > maxDepth)
            throw new SyntaxError("CBOR nesting too deep");
        const first = byte(), major = first >>> 5, add = first & 31;
        if (major === 7) {
            if (add === 20)
                return false;
            if (add === 21)
                return true;
            if (add === 22)
                return null;
            if (add === 23)
                return undefined;
            if (add < 20)
                return new CborSimple(add);
            if (add === 24) {
                const value = byte();
                if (value < 32)
                    throw new SyntaxError("non-preferred simple value");
                return new CborSimple(value);
            }
            if (add >= 28)
                throw new SyntaxError("reserved or break CBOR value");
            const raw = take(add === 25 ? 2n : add === 26 ? 4n : 8n);
            const view = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
            if (add === 25)
                return halfFloat(view.getUint16(0));
            const value = add === 26 ? view.getFloat32(0) : view.getFloat64(0);
            if (Number.isNaN(value) ||
                fitsHalf(value) ||
                (add === 27 && Math.fround(value) === value))
                throw new SyntaxError("CBOR float is not in its shortest form");
            return value;
        }
        const length = argument(add);
        if (major === 0)
            return length;
        if (major === 1)
            return -1n - length;
        if (major === 2)
            return take(length);
        if (major === 3)
            return utf8.decode(take(length));
        if (major === 6)
            return new CborTag(length, item(depth + 1));
        // Every element takes at least one byte: refuse a count the rest of the
        // input cannot hold before looping over it.
        if (length > BigInt(data.length - offset))
            throw new SyntaxError("truncated CBOR");
        if (major === 4) {
            const out = [];
            for (let i = 0n; i < length; i += 1n)
                out.push(item(depth + 1));
            return out;
        }
        const entries = [], keys = new Set();
        for (let i = 0n; i < length; i += 1n) {
            const key = item(depth + 1), identity = identityOf(key);
            if (keys.has(identity))
                throw new SyntaxError("duplicate CBOR map key");
            keys.add(identity);
            entries.push([key, item(depth + 1)]);
        }
        return new CborMap(entries);
    };
    const value = item(0);
    if (offset !== data.length)
        throw new SyntaxError("trailing CBOR bytes");
    return value;
}
function halfFloat(bits) {
    const exponent = (bits >>> 10) & 0x1f, fraction = bits & 0x3ff, sign = bits & 0x8000 ? -1 : 1;
    if (exponent === 0)
        return sign * fraction * 2 ** -24;
    if (exponent === 31)
        return fraction ? Number.NaN : sign * Infinity;
    return sign * (1 + fraction / 1024) * 2 ** (exponent - 15);
}
/** Whether a float is exactly representable in IEEE 754 half precision. */
function fitsHalf(value) {
    const magnitude = Math.abs(value);
    if (magnitude === 0 || magnitude === Infinity)
        return true;
    if (magnitude > 65504)
        return false;
    const exponent = Math.floor(Math.log2(magnitude));
    return Number.isInteger(magnitude * 2 ** (exponent >= -14 ? 10 - exponent : 24));
}
function identityOf(value) {
    if (typeof value === "bigint")
        return `i${value}`;
    if (typeof value === "number")
        return `f${value}`;
    if (typeof value === "string")
        return `t${JSON.stringify(value)}`;
    if (value instanceof Uint8Array)
        return `b${value.join()}`;
    if (Array.isArray(value))
        return `a[${value.map(identityOf).join(",")}]`;
    if (value instanceof CborMap)
        return `m{${value.entries
            .map(([k, v]) => `${identityOf(k)}:${identityOf(v)}`)
            .sort()
            .join(",")}}`;
    if (value instanceof CborTag)
        return `g${value.tag}(${identityOf(value.value)})`;
    if (value instanceof CborSimple)
        return `s${value.value}`;
    return `s${String(value)}`;
}
const sha256 = async (bytes) => hexToBytes(await sha256Hex(bytes));
function largestPowerOfTwoBelow(n) {
    let k = 1n;
    while (k * 2n < n)
        k *= 2n;
    return k;
}
/** The number of audit-path siblings of `index` in a tree of `size` leaves. */
function expectedPathLength(size, index) {
    let count = 0;
    while (size > 1n) {
        const k = largestPowerOfTwoBelow(size);
        if (index < k)
            size = k;
        else
            [size, index] = [size - k, index - k];
        count += 1;
    }
    return count;
}
/** Fold a leaf entry up its RFC 6962 section 2.1.1 audit path to the root. */
async function rootFromInclusion(entry, index, size, path) {
    // The path length was checked against (size, index), so every level has
    // its sibling; the outermost sibling is last.
    const siblings = [...path];
    const fold = async (n, m) => {
        if (n === 1n)
            return sha256(concat(Uint8Array.of(0), entry));
        const k = largestPowerOfTwoBelow(n);
        const sibling = siblings.pop();
        return m < k
            ? sha256(concat(Uint8Array.of(1), await fold(k, m), sibling))
            : sha256(concat(Uint8Array.of(1), sibling, await fold(n - k, m - k)));
    };
    return fold(size, index);
}
function inclusionProof(blob) {
    const value = decodeReceiptItem(blob, false);
    if (!Array.isArray(value) || value.length !== 3)
        throw new SyntaxError("inclusion proof must be [tree_size, leaf_index, [path]]");
    const [size, index, path] = value;
    if (typeof size !== "bigint" || typeof index !== "bigint")
        throw new SyntaxError("inclusion proof sizes must be integers");
    if (!Array.isArray(path) || path.length > MAX_AUDIT_PATH)
        throw new SyntaxError("inclusion proof path must be a short array");
    const nodes = path;
    if (!nodes.every((node) => node instanceof Uint8Array && node.length === 32))
        throw new SyntaxError("inclusion proof path nodes must be 32 bytes");
    if (index < 0n || index >= size || size > MAX_TREE_SIZE)
        throw new SyntaxError("invalid tree size or leaf index");
    if (nodes.length !== expectedPathLength(size, index))
        throw new SyntaxError("invalid inclusion proof path length");
    return { size, index, path: nodes };
}
// DER AlgorithmIdentifiers: id-ecPublicKey with prime256v1, and id-Ed25519.
const P256_ALGORITHM = hexToBytes("301306072a8648ce3d020106082a8648ce3d030107");
const ED25519_ALGORITHM = hexToBytes("300506032b6570");
/**
 * The key type a DER SubjectPublicKeyInfo names by its AlgorithmIdentifier:
 * `p256` (ECDSA over P-256), `ed25519`, or `other` for any other key, curve
 * or unreadable bytes.
 */
export function spkiKeyType(spki) {
    // SEQUENCE { AlgorithmIdentifier, BIT STRING }, with a short- or
    // long-form outer length; the AlgorithmIdentifiers above are short.
    if (spki[0] !== 0x30 || spki[1] === undefined)
        return "other";
    const lengthBytes = spki[1] & 0x80 ? spki[1] & 0x7f : 0;
    if (lengthBytes > 2)
        return "other";
    let length = lengthBytes ? 0 : spki[1];
    for (let i = 0; i < lengthBytes; i += 1)
        length = length * 256 + (spki[2 + i] ?? 0);
    const start = 2 + lengthBytes;
    if (start + length !== spki.length)
        return "other";
    const algorithmLength = spki[start + 1];
    if (spki[start] !== 0x30 ||
        algorithmLength === undefined ||
        algorithmLength & 0x80)
        return "other";
    const algorithm = spki.subarray(start, start + 2 + algorithmLength);
    const same = (expected) => algorithm.length === expected.length &&
        algorithm.every((byte, i) => byte === expected[i]);
    return same(P256_ALGORITHM)
        ? "p256"
        : same(ED25519_ALGORITHM)
            ? "ed25519"
            : "other";
}
/**
 * Verify a COSE Receipt for the leaf entry `leaf` (its raw bytes, not its
 * RFC 6962 leaf hash) under `publicKeySpki` (DER SubjectPublicKeyInfo, an
 * Ed25519 key for EdDSA or a P-256 key for ES256). The receipt must be a
 * tag-18 COSE_Sign1 with a detached payload, protected `vds` 1
 * (RFC9162_SHA256) and `alg` EdDSA (-8), Ed25519 (-19) or ES256 (-7), and the alg
 * fixes the key type (ES256 only under a P-256 key, EdDSA and Ed25519 only
 * under an Ed25519 key, both checked strictly), as
 * vectors/bundle/strict/README.md "COSE Receipts" states. Never throws, except ComputationFailedError.
 */
export async function verifyCoseReceipt(receipt, leaf, publicKeySpki) {
    const fail = (reason) => ({
        ok: false,
        reason,
    });
    try {
        if (receipt.length > MAX_MESSAGE_BYTES)
            return fail("receipt too large");
        const outer = decodeReceiptItem(receipt, true);
        if (!(outer instanceof CborTag) ||
            outer.tag !== COSE_SIGN1_TAG ||
            !Array.isArray(outer.value) ||
            outer.value.length !== 4)
            return fail("receipt is not a COSE_Sign1 message");
        const [protectedBytes, unprotected, payload, signature] = outer.value;
        if (!(protectedBytes instanceof Uint8Array))
            return fail("receipt is not a COSE_Sign1 message");
        // An attached payload would be signed in place of the root the proof
        // rebuilds, binding nothing to the leaf: refused even when it verifies.
        if (payload !== null)
            return fail("receipt payload is attached; a receipt's payload must be detached");
        const headers = protectedBytes.length
            ? decodeReceiptItem(protectedBytes, false)
            : new CborMap([]);
        if (!(headers instanceof CborMap))
            return fail("protected header is not a map");
        if (headers.get(HDR_VDS) !== VDS_RFC9162_SHA256)
            return fail("receipt vds is not RFC9162_SHA256 (1)");
        const alg = headers.get(HDR_ALG);
        if (alg !== ALG_EDDSA && alg !== ALG_ED25519 && alg !== ALG_ES256)
            return fail("receipt alg is not EdDSA (-8), Ed25519 (-19) or ES256 (-7)");
        // The algorithm fixes the key type, read from the key itself so that a
        // key WebCrypto cannot import (secp256k1, say) fails rather than going
        // unchecked.
        const keyType = spkiKeyType(publicKeySpki);
        if (alg === ALG_ES256 && keyType !== "p256")
            return fail("receipt alg ES256 needs an ECDSA P-256 key");
        if (isEd25519Alg(alg) && keyType !== "ed25519")
            return fail("receipt alg EdDSA needs an Ed25519 key");
        if (headers.has(HDR_CRIT)) {
            const crit = headers.get(HDR_CRIT);
            if (!Array.isArray(crit) ||
                crit.length === 0 ||
                !crit.every((label) => typeof label === "bigint" &&
                    headers.has(label) &&
                    UNDERSTOOD.has(label)))
                return fail("crit (label 2) names a header this verifier rejects");
        }
        if (!(unprotected instanceof CborMap))
            return fail("unprotected header is not a map");
        const vdp = unprotected.get(HDR_VDP);
        const proofs = vdp instanceof CborMap ? vdp.get(VDP_INCLUSION_PROOFS) : [];
        if (!Array.isArray(proofs) || proofs.length === 0)
            return fail("vdp has no inclusion proofs (key -1)");
        if (proofs.length > MAX_INCLUSION_PROOFS)
            return fail("too many inclusion proofs");
        // Parse every candidate first: a valid proof must not hide a malformed
        // later entry in this unauthenticated array.
        const candidates = proofs.map((proof) => {
            if (!(proof instanceof Uint8Array))
                throw new SyntaxError("inclusion proof entry is not a byte string");
            return inclusionProof(proof);
        });
        if (!(signature instanceof Uint8Array))
            return fail("signature is not a byte string");
        for (const { size, index, path } of candidates) {
            const root = await rootFromInclusion(leaf, index, size, path);
            const verified = await verifySignature(alg, publicKeySpki, signature, producerEnvelopeSigningBytes(protectedBytes, root));
            if (verified === "unavailable")
                return {
                    ok: false,
                    reason: "this runtime cannot verify the receipt's algorithm",
                    unavailable: true,
                };
            if (verified)
                return { ok: true, protectedHeaders: headers };
        }
        return fail("receipt signature did not verify under the key");
    }
    catch (error) {
        rethrowComputationFailure(error);
        return fail(`unreadable receipt: ${String(error)}`);
    }
}
/** EdDSA (-8) and Ed25519 (-19) are both Ed25519 under the strict check. */
function isEd25519Alg(alg) {
    return alg === ALG_EDDSA || alg === ALG_ED25519;
}
async function verifySignature(alg, spki, signature, signed) {
    if (isEd25519Alg(alg) && !strictEd25519(spki.subarray(-32), signature))
        return false;
    const subtle = globalThis.crypto
        ?.subtle;
    if (subtle === undefined)
        return "unavailable";
    const [importAlgorithm, verifyAlgorithm] = isEd25519Alg(alg)
        ? [{ name: "Ed25519" }, { name: "Ed25519" }]
        : alg === ALG_ES256 && signature.length === 64
            ? [
                { name: "ECDSA", namedCurve: "P-256" },
                { name: "ECDSA", hash: "SHA-256" },
            ]
            : [];
    if (importAlgorithm === undefined || verifyAlgorithm === undefined)
        return false;
    let key;
    try {
        key = await subtle.importKey("spki", spki, importAlgorithm, false, ["verify"]);
    }
    catch (error) {
        refusalOnly(error);
        // The key type already matches the algorithm. If this runtime imports a
        // known-good key of that type, the refusal is about this key (an
        // Ed25519 key that is not a curve point, say): nothing verifies under
        // it. Only a runtime without the algorithm leaves the receipt unchecked.
        return (await canImport(subtle, alg, importAlgorithm))
            ? false
            : "unavailable";
    }
    return platformCall("receipt signature verify", () => subtle.verify(verifyAlgorithm, key, signature, signed));
}
/**
 * Lets an import failure through only when it is about the key or the
 * algorithm (DataError, NotSupportedError); anything else is a failed call.
 */
function refusalOnly(error) {
    const name = errorName(error);
    if (name !== "DataError" && name !== "NotSupportedError")
        throw new ComputationFailedError("receipt key import", error);
}
// Valid public keys, one per algorithm, to tell a runtime that lacks the
// algorithm from a key the runtime refuses.
const REFERENCE_KEYS = new Map([
    [
        ALG_ED25519,
        // The same Ed25519 reference key serves -8 and -19.
        hexToBytes("302a300506032b6570032100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"),
    ],
    [
        ALG_EDDSA,
        // RFC 8032 section 7.1, TEST 1 public key.
        hexToBytes("302a300506032b6570032100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"),
    ],
    [
        ALG_ES256,
        hexToBytes("3059301306072a8648ce3d020106082a8648ce3d030107034200046b71eb63d74b4e1796e296f523109ef03a86ff4eab8c912dda8ce08eaf9147e0f9af809305d94023605d22a4273b64848f851d1f9d95c01b4bd472c65e890455"),
    ],
]);
async function canImport(subtle, alg, algorithm) {
    try {
        await subtle.importKey("spki", REFERENCE_KEYS.get(alg), algorithm, false, ["verify"]);
        return true;
    }
    catch (error) {
        refusalOnly(error);
        return false;
    }
}
//# sourceMappingURL=cose-receipt.js.map