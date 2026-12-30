// The COSE_Key public keys a Producer Envelope is verified under, their COSE
// Key Thumbprints (RFC 9679) and the signature check for the Producer Envelope
// algorithms. Mirrors go/cosekey and python/agent_action_capsule/cosekey.py.
// Two key types are known: OKP with crv Ed25519 (RFC 9053) and AKP for ML-DSA-65
// and ML-DSA-87 (RFC 9964). Nothing here imports Node, so it runs in a browser.
import { smallOrderEd25519Key } from "./ed25519-strict.js";
import { ComputationFailedError, errorName, loadMlDsaFallback, platformCall, } from "./json.js";
import { sha256 } from "./sha256.js";
import { concat, producerPublicKeySpki } from "./producer-envelope-wire.js";
export const KTY_OKP = 1;
export const KTY_AKP = 7;
export const CRV_ED25519 = 6;
export const ALG_EDDSA = -8;
/**
 * RFC 9864 fully specified Ed25519: a receipt alg beside -8. It is not in
 * ALGORITHMS, the Producer Envelope table, which stays at -8.
 */
export const ALG_ED25519 = -19;
export const ALG_MLDSA65 = -49;
export const ALG_MLDSA87 = -50;
/**
 * The one table of Producer Envelope algorithms. For EdDSA the `kid` is the raw
 * key; for ML-DSA it is a COSE Key Thumbprint, SHA-256 (32 bytes) or, for
 * ML-DSA-87 only (CNSA 2.0 profile), SHA-384 (48 bytes). Accepting a further
 * algorithm later is one entry here and its verification branch.
 */
export const ALGORITHMS = new Map([
    [ALG_EDDSA, spec("EdDSA", KTY_OKP, 64, 32, [32])],
    [ALG_MLDSA65, spec("ML-DSA-65", KTY_AKP, 3309, 1952, [32], "ML-DSA-65")],
    [ALG_MLDSA87, spec("ML-DSA-87", KTY_AKP, 4627, 2592, [32, 48], "ML-DSA-87")],
]);
function spec(name, kty, signatureSize, publicKeySize, kidSizes, webCrypto) {
    return { name, kty, signatureSize, publicKeySize, kidSizes, webCrypto };
}
const MAX_KEY_BYTES = 8192;
const MAX_KEY_NESTING = 4;
const MAX_CONTAINER = 16;
/**
 * A COSE_Key item reader with the Go parser's acceptance rules: definite
 * lengths only, an argument need not be in its shortest form, bounded nesting
 * and container size. Integers and byte strings are returned; any other value
 * is skipped as `undefined`.
 */
class KeyReader {
    data;
    offset = 0;
    constructor(data) {
        this.data = data;
    }
    byte() {
        const value = this.data[this.offset++];
        if (value === undefined)
            throw new SyntaxError("truncated CBOR");
        return value;
    }
    argument(add) {
        if (add < 24)
            return BigInt(add);
        const width = add === 24 ? 1 : add === 25 ? 2 : add === 26 ? 4 : add === 27 ? 8 : 0;
        if (width === 0)
            throw new SyntaxError("indefinite or reserved CBOR additional information");
        let value = 0n;
        for (let i = 0; i < width; i += 1)
            value = (value << 8n) | BigInt(this.byte());
        return value;
    }
    /** A length or count: an argument that fits a safe integer. */
    count(add) {
        const value = this.argument(add);
        if (value > BigInt(Number.MAX_SAFE_INTEGER))
            throw new SyntaxError("CBOR length is too large");
        return Number(value);
    }
    skip(length) {
        this.offset += length;
        if (this.offset > this.data.length)
            throw new SyntaxError("truncated CBOR");
    }
    /** The pair count of a map head, bounded. */
    mapPairs() {
        const first = this.byte();
        if (first >>> 5 !== 5)
            throw new SyntaxError("not a map");
        const pairs = this.count(first & 31);
        if (pairs > MAX_CONTAINER)
            throw new SyntaxError("CBOR map exceeds the pair limit");
        return pairs;
    }
    /**
     * One data item at nesting `level` (the top-level map is level 1, its
     * entries level 2). Integers, byte strings and text are returned, any other
     * value as `undefined`. Containers nest at most four levels and hold at most
     * sixteen entries, and no map repeats a key at any depth.
     */
    item(level) {
        const first = this.byte(), major = first >>> 5;
        if (major === 7) {
            const add = first & 31;
            if (add >= 28)
                throw new SyntaxError("reserved CBOR value");
            this.skip(add === 24 ? 1 : add === 25 ? 2 : add === 26 ? 4 : add === 27 ? 8 : 0);
            return undefined;
        }
        const add = first & 31;
        if (major === 0 || major === 1) {
            const argument = this.argument(add);
            const value = major === 0 ? argument : -1n - argument;
            if (value < -(2n ** 63n) || value >= 2n ** 63n)
                throw new SyntaxError("integer does not fit 64 bits");
            return value;
        }
        if (major === 6) {
            // A tag number is any 64-bit value; only lengths and counts must be safe integers.
            this.argument(add);
            // Go lets a tag chain run one level deeper than an array or map chain.
            if (level > MAX_KEY_NESTING + 1)
                throw new SyntaxError("CBOR nesting exceeds the limit");
            this.item(level + 1);
            return undefined;
        }
        const count = this.count(add);
        if (major === 2 || major === 3) {
            const end = this.offset + count;
            if (end > this.data.length)
                throw new SyntaxError("truncated CBOR");
            const bytes = this.data.slice(this.offset, end);
            this.offset = end;
            return major === 2 ? bytes : utf8.decode(bytes);
        }
        if (level > MAX_KEY_NESTING)
            throw new SyntaxError("CBOR nesting exceeds the limit");
        if (count > MAX_CONTAINER)
            throw new SyntaxError("CBOR container exceeds the limit");
        if (major === 4) {
            for (let i = 0; i < count; i += 1)
                this.item(level + 1);
            return undefined;
        }
        const seen = new Set();
        for (let i = 0; i < count; i += 1) {
            const start = this.offset;
            const key = this.item(level + 1);
            const identity = typeof key === "bigint"
                ? `i${key}`
                : typeof key === "string"
                    ? `t${key}`
                    : key instanceof Uint8Array
                        ? `b${key.join()}`
                        : `o${this.data.subarray(start, this.offset).join()}`;
            if (seen.has(identity))
                throw new SyntaxError("duplicate CBOR map key");
            seen.add(identity);
            this.item(level + 1);
        }
        return undefined;
    }
}
// ignoreBOM: a leading U+FEFF is part of the text, not a marker to drop.
const utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
/** Decode one public COSE_Key; throws `TypeError` when it is not acceptable. */
export function parseCoseKey(data) {
    if (!(data instanceof Uint8Array) ||
        data.length === 0 ||
        data.length > MAX_KEY_BYTES)
        throw new TypeError("COSE_Key size is invalid");
    const labels = new Map();
    try {
        const reader = new KeyReader(data);
        const count = reader.mapPairs();
        for (let i = 0; i < count; i += 1) {
            const label = reader.item(2);
            if (typeof label !== "bigint")
                throw new SyntaxError("label is not an integer");
            if (labels.has(label))
                throw new SyntaxError("duplicate map key");
            labels.set(label, reader.item(2));
        }
        if (reader.offset !== data.length)
            throw new SyntaxError("trailing CBOR data");
    }
    catch (error) {
        throw new TypeError(`COSE_Key is not a map with integer labels: ${String(error)}`);
    }
    // Integers of the key's own parameters are small; a 64-bit extension value
    // is only ever compared, never read.
    const kty = labels.get(1n);
    if (typeof kty !== "bigint")
        throw new TypeError("COSE_Key kty (1) is missing or not an integer");
    let alg = 0n;
    if (labels.has(3n)) {
        const value = labels.get(3n);
        if (typeof value !== "bigint")
            throw new TypeError("COSE_Key alg (3) is not an integer");
        alg = value;
    }
    if (kty === BigInt(KTY_OKP)) {
        if (labels.has(-4n))
            throw new TypeError("COSE_Key carries private key material (d)");
        if (labels.get(-1n) !== BigInt(CRV_ED25519))
            throw new TypeError("OKP COSE_Key crv (-1) is not Ed25519 (6)");
        const x = labels.get(-2n);
        if (!(x instanceof Uint8Array) || x.length !== 32)
            throw new TypeError("OKP COSE_Key x (-2) is not 32 bytes");
        if (alg !== 0n && alg !== BigInt(ALG_EDDSA) && alg !== BigInt(ALG_ED25519))
            throw new TypeError("OKP COSE_Key alg is not EdDSA (-8) or Ed25519 (-19)");
        return { kty: KTY_OKP, alg: Number(alg), crv: CRV_ED25519, pub: x };
    }
    if (kty === BigInt(KTY_AKP)) {
        if (labels.has(-2n))
            throw new TypeError("COSE_Key carries private key material (priv)");
        const algSpec = ALGORITHMS.get(Number(alg));
        if (algSpec === undefined || algSpec.kty !== KTY_AKP)
            throw new TypeError("AKP COSE_Key alg (3) is not ML-DSA-65 (-49) or ML-DSA-87 (-50)");
        const pub = labels.get(-1n);
        if (!(pub instanceof Uint8Array) || pub.length !== algSpec.publicKeySize)
            throw new TypeError(`AKP COSE_Key pub (-1) is not ${algSpec.publicKeySize} bytes`);
        return { kty: KTY_AKP, alg: Number(alg), crv: 0, pub };
    }
    throw new TypeError(`COSE_Key kty ${kty} is not OKP (1) or AKP (7)`);
}
function head(major, n) {
    const m = major << 5;
    if (n < 24)
        return Uint8Array.of(m | n);
    if (n < 256)
        return Uint8Array.of(m | 24, n);
    if (n < 65536)
        return Uint8Array.of(m | 25, n >>> 8, n & 0xff);
    return Uint8Array.of(m | 26, (n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff);
}
const int = (n) => (n < 0 ? head(1, -1 - n) : head(0, n));
const bytes = (b) => concat(head(2, b.length), b);
/**
 * The RFC 9679 COSE Key Thumbprint of `key` under SHA-256 or SHA-384: the hash
 * of the deterministically encoded map of the key type's required parameters,
 * kty, crv and x for OKP and kty, alg and pub for AKP (RFC 9964 section 6),
 * keys in bytewise order of their encodings: 1, 3, -1, -2. Undefined when this
 * runtime has no way to compute the hash at all (SHA-384 needs SubtleCrypto).
 * Rejects with ComputationFailedError when SubtleCrypto rejects the digest,
 * also for a hash it does not support.
 */
export async function coseKeyThumbprint(key, hash) {
    let input;
    if (key.kty === KTY_OKP)
        input = concat(Uint8Array.of(0xa3, 0x01), int(KTY_OKP), Uint8Array.of(0x20), int(key.crv), Uint8Array.of(0x21), bytes(key.pub));
    else if (key.kty === KTY_AKP)
        input = concat(Uint8Array.of(0xa3, 0x01), int(KTY_AKP), Uint8Array.of(0x03), int(key.alg), Uint8Array.of(0x20), bytes(key.pub));
    else
        return undefined;
    const subtle = globalThis.crypto
        ?.subtle;
    if (typeof subtle?.digest === "function")
        return new Uint8Array(await platformCall(`${hash} digest`, () => subtle.digest(hash, input), []));
    return hash === "SHA-256" ? sha256(input) : undefined;
}
/**
 * The candidate whose thumbprint, under the hash the `kid` length selects,
 * equals `kid`. Not found when none matches or the length selects no hash. A
 * candidate of a key type with no thumbprint is skipped, as in Go;
 * `digestUnavailable` names the hash the runtime could not compute at all.
 * The key returned is a snapshot taken before hashing, so the key that was
 * matched is the key that gets verified even if the caller mutates theirs.
 */
export async function selectKey(kid, candidates) {
    const hash = kid.length === 32 ? "SHA-256" : kid.length === 48 ? "SHA-384" : undefined;
    if (hash === undefined)
        return { found: false };
    for (const original of candidates) {
        if (original.kty !== KTY_OKP && original.kty !== KTY_AKP)
            continue;
        const candidate = {
            ...original,
            pub: Uint8Array.from(original.pub),
        };
        const print = await coseKeyThumbprint(candidate, hash);
        if (print === undefined)
            return { found: false, digestUnavailable: hash };
        if (print.length === kid.length && print.every((b, i) => b === kid[i]))
            return { found: true, key: candidate };
    }
    return { found: false };
}
/** A signature check that could not run: this runtime has no verifier for the algorithm. */
export class SignatureNotChecked extends Error {
    constructor(reason) {
        super(reason);
        this.name = "SignatureNotChecked";
    }
}
/**
 * Whether `signature` over `message` verifies under `key` for `alg`: with the
 * runtime's WebCrypto first and, for ML-DSA where WebCrypto cannot check it,
 * with the pure-JavaScript verifier in `@noble/post-quantum`. `valid` is false,
 * never a throw, when `alg` does not fit the key or the key or signature has
 * the wrong length. ML-DSA uses the empty context. Throws
 * {@link SignatureNotChecked} when no verifier is available or the fallback
 * fails (cannot be loaded, or throws), which is not a failed signature.
 */
export async function verifyWithKeyChecked(key, alg, message, signature) {
    // -19 is an Ed25519 receipt alg; it verifies as -8 does.
    const algSpec = ALGORITHMS.get(alg === ALG_ED25519 ? ALG_EDDSA : alg);
    const subtle = globalThis.crypto
        ?.subtle;
    if (algSpec === undefined || key.kty !== algSpec.kty)
        return { valid: false };
    if (key.pub.length !== algSpec.publicKeySize ||
        signature.length !== algSpec.signatureSize)
        return { valid: false };
    if (algSpec.webCrypto === undefined) {
        if (smallOrderEd25519Key(key.pub))
            return { valid: false };
        if (subtle === undefined)
            throw new SignatureNotChecked("this runtime has no WebCrypto");
        let ed25519;
        try {
            ed25519 = await subtle.importKey("spki", producerPublicKeySpki(key.pub), { name: "Ed25519" }, false, ["verify"]);
        }
        catch (error) {
            if (errorName(error) === "DataError")
                return { valid: false };
            if (errorName(error) === "NotSupportedError")
                throw new SignatureNotChecked("this runtime's WebCrypto has no Ed25519");
            throw new ComputationFailedError("Ed25519 key import", error);
        }
        return {
            valid: await platformCall("Ed25519 verify", () => subtle.verify({ name: "Ed25519" }, ed25519, signature, message)),
            checker: "webcrypto",
        };
    }
    if (key.alg !== alg)
        return { valid: false };
    let imported;
    if (subtle !== undefined) {
        try {
            imported = await subtle.importKey(
            // Node and the WebCrypto ML-DSA draft name the raw public key format
            // "raw-public"; the DOM typings do not list it yet.
            "raw-public", key.pub, { name: algSpec.webCrypto }, false, ["verify"]);
        }
        catch (error) {
            // A runtime with ML-DSA rejects a malformed key with a DataError. Node 22
            // throws a TypeError for the raw-public format, others a
            // NotSupportedError for the algorithm name: they have no native ML-DSA
            // and fall back to the JavaScript verifier.
            const reason = errorName(error);
            if (reason === "DataError")
                return { valid: false };
            if (reason !== "NotSupportedError" && reason !== "TypeError")
                throw new ComputationFailedError(`${algSpec.name} key import`, error);
        }
    }
    if (imported !== undefined) {
        const native = imported;
        return {
            valid: await platformCall(`${algSpec.name} verify`, () => subtle.verify({ name: algSpec.webCrypto }, native, signature, message)),
            checker: "webcrypto",
        };
    }
    // Only a normal return is an answer: a failed load or any throw from the
    // library leaves the signature not checked, never verified and never invalid.
    const fallback = await loadMlDsaFallback();
    const verify = fallback?.get(alg);
    if (verify === undefined)
        throw new SignatureNotChecked(`this runtime's WebCrypto has no ${algSpec.name} and the JavaScript fallback could not be loaded`);
    let valid;
    try {
        valid = verify(signature, message, key.pub);
    }
    catch (error) {
        throw new SignatureNotChecked(`the JavaScript ${algSpec.name} verifier failed (${errorName(error)})`);
    }
    return { valid, checker: "noble-post-quantum" };
}
/** {@link verifyWithKeyChecked} without the checker, for callers that only need the answer. */
export async function verifyWithKey(key, alg, message, signature) {
    return (await verifyWithKeyChecked(key, alg, message, signature)).valid;
}
/**
 * A copy of the caller's keys, taken before a verifier's first await, so a
 * change to the caller's list or key bytes cannot alter a verification under
 * way.
 */
export const snapshotKeys = (keys) => (keys ?? []).map((k) => ({ ...k, pub: Uint8Array.from(k.pub) }));
//# sourceMappingURL=cosekey.js.map