import { ALG_EDDSA, ALG_MLDSA87, ALGORITHMS, coseKeyThumbprint, KTY_AKP, selectKey, SignatureNotChecked, verifyWithKeyChecked, } from "./cosekey.js";
import { smallOrderEd25519Key } from "./ed25519-strict.js";
import { ComputationFailedError, digestCapability, jcs, JsonNumber, platformCall, rethrowComputationFailure, sha256Hex, } from "./json.js";
import { nestedTooDeep } from "./nesting.js";
import { CONTENT_TYPE, equalBytes, hex64, hexToBytes, producerEnvelopeSigningBytes, producerPublicKeySpki, } from "./producer-envelope-wire.js";
export { ALGORITHMS, coseKeyThumbprint, parseCoseKey, } from "./cosekey.js";
/** Envelope bytes at most; an ML-DSA-87 envelope is 4746 bytes, 4762 with a SHA-384 kid. */
export const MAX_ENVELOPE_BYTES = 8192;
const MAX_CONTAINER = 16;
const KID_RULES = new Map([
    [
        ALG_EDDSA,
        "protected kid (label 4) MUST be the raw 32-byte Ed25519 public key",
    ],
    [
        -49,
        "protected kid (label 4) MUST be the 32-byte SHA-256 COSE Key Thumbprint of the ML-DSA-65 key",
    ],
    [
        -50,
        "protected kid (label 4) MUST be the 32-byte SHA-256 or 48-byte SHA-384 COSE Key Thumbprint of the ML-DSA-87 key",
    ],
]);
class Reader {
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
    length(major) {
        const first = this.byte();
        if (first >>> 5 !== major)
            throw new SyntaxError("unexpected CBOR type");
        return Number(this.argument(first & 31));
    }
    bytes() {
        return this.take(this.length(2));
    }
    take(length) {
        const end = this.offset + length;
        if (end > this.data.length)
            throw new SyntaxError("truncated CBOR bytes");
        const value = this.data.slice(this.offset, end);
        this.offset = end;
        return value;
    }
    /**
     * A definite-length argument of any width in its shortest form, refusing
     * indefinite lengths and an argument a narrower head could carry.
     */
    argument(add) {
        if (add < 24)
            return BigInt(add);
        const width = add === 24 ? 1 : add === 25 ? 2 : add === 26 ? 4 : add === 27 ? 8 : 0;
        if (width === 0)
            throw new SyntaxError("unsupported or indefinite CBOR length");
        let value = 0n;
        for (let i = 0; i < width; i += 1)
            value = (value << 8n) | BigInt(this.byte());
        if (value < [24n, 1n << 8n, 1n << 16n, 1n << 32n][add - 24])
            throw new SyntaxError("CBOR argument is not in its shortest form");
        return value;
    }
    /**
     * One header value, typed only as far as the envelope checks need: integers,
     * text and byte strings keep their CBOR type, so a float or a boolean never
     * compares equal to an integer label or algorithm. Anything else is kept
     * only as an opaque value identity, for map-key equality. Every item is held to the profile's encoding
     * rules: the shortest form of each argument and float, unique map keys, and
     * no tag, which only the outer COSE_Sign1 carries.
     */
    item(depth = 0) {
        if (depth > 8)
            throw new SyntaxError("CBOR nesting too deep");
        const first = this.byte(), major = first >>> 5, add = first & 31;
        if (major === 7) {
            // Simple values 0-23 inline, 24 with a one-byte value of at least 32,
            // then half, single and double floats. 28-30 are reserved and 31 is a
            // break, which a definite-length map never contains.
            if (add >= 28)
                throw new SyntaxError("reserved or break CBOR value");
            const start = this.offset - 1;
            if (add === 24 && this.byte() < 32)
                throw new SyntaxError("non-preferred CBOR simple value");
            if (add > 24) {
                const raw = this.take(add === 25 ? 2 : add === 26 ? 4 : 8);
                const view = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
                if (add === 26
                    ? notShortest(view.getFloat32(0), fitsHalf)
                    : add === 27 &&
                        notShortest(view.getFloat64(0), (v) => Math.fround(v) === v))
                    throw new SyntaxError("CBOR float is not in its shortest form");
            }
            return { opaque: `s${this.data.subarray(start, this.offset).join()}` };
        }
        const argument = this.argument(add);
        if (major === 0 || major === 1)
            return { int: major === 0 ? argument : -1n - argument };
        const length = Number(argument);
        if (major === 2)
            return this.take(length);
        if (major === 3)
            return utf8.decode(this.take(length));
        if (major === 6)
            throw new SyntaxError("only the outer COSE_Sign1 may carry a CBOR tag");
        if (length > MAX_CONTAINER)
            throw new SyntaxError("CBOR container exceeds the element limit");
        const entries = [];
        const keys = new Set();
        for (let i = 0; i < length; i += 1) {
            const entry = identity(this.item(depth + 1));
            if (major === 4)
                entries.push(entry);
            else {
                if (keys.has(entry))
                    throw new SyntaxError("duplicate CBOR map key");
                keys.add(entry);
                entries.push(JSON.stringify([entry, identity(this.item(depth + 1))]));
            }
        }
        // Map identity ignores entry order, as CBOR map equality does.
        if (major === 5)
            entries.sort();
        return { opaque: JSON.stringify([major === 4 ? "a" : "m", entries]) };
    }
}
/** A NaN, or a value a narrower float encodes exactly, is not shortest. */
function notShortest(value, fitsNarrower) {
    return Number.isNaN(value) || fitsNarrower(value);
}
/** Whether a float is exactly representable in IEEE 754 half precision. */
function fitsHalf(value) {
    const magnitude = Math.abs(value);
    if (magnitude === 0 || magnitude === Infinity)
        return true;
    if (magnitude > 65504)
        return false;
    // Normal halves (at least 2^-14) carry 11 significant bits; subnormals are
    // multiples of 2^-24. Every float32 is a normal float64, so its exponent
    // field is exact.
    const view = new DataView(new ArrayBuffer(8));
    view.setFloat64(0, magnitude);
    const exponent = ((view.getUint16(0) >>> 4) & 0x7ff) - 1023;
    return Number.isInteger(magnitude * 2 ** (exponent >= -14 ? 10 - exponent : 24));
}
/** A string equal for two items exactly when they are the same CBOR value. */
function identity(value) {
    if (typeof value === "string")
        return `t${value}`;
    if (value instanceof Uint8Array)
        return `b${value.join()}`;
    return "int" in value ? `i${value.int}` : value.opaque;
}
// ignoreBOM: a leading U+FEFF is part of the signed text, not a marker to drop.
const utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
/**
 * Decode the protected header map: definite length, integer labels only, each
 * label once, no trailing bytes. These match the Go and Python decoders, which
 * reject a non-integer or repeated label as a malformed envelope.
 */
function protectedHeaderMap(data) {
    const reader = new Reader(data);
    const pairs = reader.length(5);
    if (pairs > 16)
        throw new SyntaxError("protected header has too many labels");
    const headers = new Map();
    for (let i = 0; i < pairs; i += 1) {
        const label = reader.item(1);
        if (typeof label !== "object" || !("int" in label))
            throw new SyntaxError("protected header label MUST be an integer");
        if (headers.has(label.int))
            throw new SyntaxError("duplicate protected header label");
        headers.set(label.int, reader.item(1));
    }
    if (reader.offset !== data.length)
        throw new SyntaxError("trailing CBOR data in protected header");
    return headers;
}
/**
 * The protected alg of an ML-DSA result that failed after its kid was read
 * (`envelope_key_unresolved`, `envelope_key_mismatch`): the result's own `alg`
 * stays unset, since nothing verified.
 */
const kidAlgs = new WeakMap();
const unverified = new WeakMap();
/**
 * Whether an unresolved ML-DSA envelope's `keyId` could name the key its
 * `kid` names, with no key to check: a thumbprint length its alg allows
 * (SHA-384 for -50 only), equal to `kid` under `kid`'s own hash. Under the
 * other hash (ML-DSA-87 only) it cannot be told apart without the key.
 */
function keyIdCouldBind(keyId, kid, alg) {
    if (keyId.length !== 32 && !(keyId.length === 48 && alg === ALG_MLDSA87))
        return false;
    return keyId.length !== kid.length || equalBytes(keyId, kid);
}
/**
 * For an ML-DSA result whose signature was not checked, snapshots of the keys
 * `kid` may name: the selected one, or every eligible candidate when this
 * runtime lacks the digest to select one.
 */
const uncheckedKeys = new WeakMap();
/**
 * The protected alg and kid of an envelope, when it is one this profile knows.
 * It verifies nothing.
 */
export function envelopeHeader(data) {
    try {
        const reader = new Reader(data);
        if (reader.byte() !== 0xd2 || reader.length(4) !== 4)
            return undefined;
        const protectedBytes = reader.bytes();
        if (reader.byte() !== 0xa0)
            return undefined;
        reader.bytes();
        reader.bytes();
        if (reader.offset !== data.length)
            return undefined;
        const headers = protectedHeaderMap(protectedBytes);
        const item = headers.get(1n);
        const alg = typeof item === "object" && "int" in item ? Number(item.int) : undefined;
        const kid = headers.get(4n);
        if (alg === undefined || !ALGORITHMS.has(alg))
            return undefined;
        if (!(kid instanceof Uint8Array))
            return undefined;
        return { alg, kid: Uint8Array.from(kid) };
    }
    catch {
        return undefined;
    }
}
/** The parts of an envelope; throws on any other bytes. */
function decodeEnvelope(data) {
    const reader = new Reader(data);
    if (reader.byte() !== 0xd2 || reader.length(4) !== 4)
        throw new SyntaxError("top-level value MUST be tagged COSE_Sign1 with four array elements");
    const protectedBytes = reader.bytes();
    if (reader.byte() !== 0xa0)
        throw new SyntaxError("unprotected header MUST be an empty map");
    const payload = reader.bytes();
    const signature = reader.bytes();
    if (reader.offset !== data.length)
        throw new SyntaxError("trailing CBOR data");
    return {
        protectedBytes,
        protectedHeaders: protectedHeaderMap(protectedBytes),
        payload,
        signature,
    };
}
/**
 * Whether `data` is an envelope under the SHA-384 content type (the CNSA 2.0
 * profile, which this package does not implement). It is refused for that, not
 * for the length of the Capsule ID it is checked against.
 */
function isSha384Envelope(data) {
    if (data.length > MAX_ENVELOPE_BYTES)
        return false;
    try {
        return (decodeEnvelope(data).protectedHeaders.get(3n) === `${CONTENT_TYPE}-sha384`);
    }
    catch {
        return false;
    }
}
/**
 * Verify an attached AAC Producer Envelope with platform WebCrypto, as the Go
 * verifier `envelope.VerifyWithKeys` does. EdDSA (-8) verifies under the raw
 * key in `kid`. ML-DSA-65 (-49) and ML-DSA-87 (-50) verify under the `keys`
 * candidate whose COSE Key Thumbprint equals `kid` (SHA-256 for a 32-byte
 * `kid`, SHA-384 for a 48-byte one, -50 only); the caller supplies the
 * candidates out of band, and with none the envelope is
 * `envelope_key_unresolved`. An ML-DSA signature is checked with the
 * runtime's WebCrypto first and, where that has no ML-DSA, with the
 * pure-JavaScript fallback; `checker` names the verifier that ran. A runtime
 * with neither (the fallback cannot load or throws) reports an otherwise
 * valid ML-DSA envelope as `ok: false`, no finding and
 * `signatureNotChecked`; see `mldsaAvailable`. `ok: false` with
 * `signatureNotChecked` set is not a failed signature: check it before
 * treating `ok: false` as invalid.
 */
export async function verifyProducerEnvelope(capsuleId, data, keys = []) {
    const fail = (code, detail) => ({
        ok: false,
        findings: [{ code, detail }],
        capsuleId,
    });
    const wrongContentType = () => fail("envelope_content_type_mismatch", `protected content type MUST be ${CONTENT_TYPE}`);
    if (!hex64.test(capsuleId))
        return isSha384Envelope(data)
            ? wrongContentType()
            : fail("capsule_id_malformed", "capsule_id MUST be 64 lowercase hexadecimal characters");
    if (data.length > MAX_ENVELOPE_BYTES)
        return fail("envelope_too_large", `producer envelope is ${data.length} bytes; maximum is ${MAX_ENVELOPE_BYTES}`);
    // Own the bytes: a Node Buffer's slice is a view, and the signed bytes are
    // read after awaits, so the caller reusing the buffer must not change them.
    data = Uint8Array.from(data);
    try {
        const { protectedBytes, protectedHeaders, payload, signature } = decodeEnvelope(data);
        // Same order as Go and Python, so one malformed header yields one code.
        const algorithmItem = protectedHeaders.get(1n);
        const alg = typeof algorithmItem === "object" && "int" in algorithmItem
            ? Number(algorithmItem.int)
            : undefined;
        const algSpec = alg === undefined ? undefined : ALGORITHMS.get(alg);
        if (alg === undefined || algSpec === undefined)
            return fail("envelope_algorithm_mismatch", "protected alg (label 1) MUST be EdDSA (-8), ML-DSA-65 (-49) or ML-DSA-87 (-50)");
        if (protectedHeaders.get(3n) !== CONTENT_TYPE)
            return wrongContentType();
        const kid = protectedHeaders.get(4n);
        if (!(kid instanceof Uint8Array) || !algSpec.kidSizes.includes(kid.length))
            return fail("envelope_kid_invalid", KID_RULES.get(alg));
        if (protectedHeaders.size !== 3)
            return fail("envelope_protected_headers_invalid", "protected header MUST contain exactly alg, content type, and kid");
        if (!equalBytes(payload, hexToBytes(capsuleId)))
            return fail("envelope_payload_mismatch", "attached payload MUST equal the raw 32-byte Capsule ID");
        if (signature.length !== algSpec.signatureSize)
            return fail("envelope_signature_invalid", alg === ALG_EDDSA
                ? "Ed25519 signature MUST be 64 bytes"
                : `signature MUST be ${algSpec.signatureSize} bytes for alg ${alg}`);
        if (alg === ALG_EDDSA) {
            // A small-order key verifies a forged signature over any message, and
            // WebCrypto's verdict on it depends on the runtime (#322).
            if (smallOrderEd25519Key(kid))
                return fail("envelope_signature_invalid", "Ed25519 key is of small order");
            // Read before the calls: no SubtleCrypto at all is not a failed one.
            const subtle = globalThis.crypto.subtle;
            let verified;
            try {
                const key = await platformCall("Ed25519 key import", () => subtle.importKey("spki", producerPublicKeySpki(kid), { name: "Ed25519" }, false, ["verify"]));
                verified = await platformCall("Ed25519 verify", () => subtle.verify({ name: "Ed25519" }, key, signature, producerEnvelopeSigningBytes(protectedBytes, payload)));
            }
            catch (error) {
                // Which key the envelope names is known without the signature check.
                if (error instanceof ComputationFailedError)
                    unverified.set(error, { alg, kid: Uint8Array.from(kid) });
                throw error;
            }
            if (!verified)
                return fail("envelope_signature_invalid", "Ed25519 signature verification failed");
            return {
                ok: true,
                findings: [],
                capsuleId,
                publicKey: Uint8Array.from(kid),
                alg,
                kid: Uint8Array.from(kid),
            };
        }
        // `alg` is the verified algorithm, as Go's result: set on success or when
        // the signature was well formed but unchecked. `kid` is set once the
        // algorithm and kid checks passed, so a failure after key selection still
        // says it was an ML-DSA envelope.
        const kidCopy = Uint8Array.from(kid);
        const failAfterKid = (code, detail) => {
            const failed = { ...fail(code, detail), kid: kidCopy };
            kidAlgs.set(failed, alg);
            return failed;
        };
        const notChecked = (reason, named) => {
            const result = {
                ok: false,
                findings: [],
                capsuleId,
                alg,
                kid: kidCopy,
                signatureNotChecked: reason,
            };
            uncheckedKeys.set(result, named);
            return result;
        };
        // Only where no candidate can be selected (a SHA-384 kid and no
        // SubtleCrypto) are all eligible ones needed, copied before the first await.
        const eligible = kid.length === 48 && digestCapability() !== "webcrypto"
            ? keys
                .filter((k) => k.kty === KTY_AKP &&
                k.alg === alg &&
                k.pub.length === algSpec.publicKeySize)
                .map((k) => ({ ...k, pub: Uint8Array.from(k.pub) }))
            : [];
        const selection = await selectKey(kid, keys);
        if (!selection.found) {
            // With no digest for this kid length nothing could be compared, so
            // nothing was checked: the honest result is "not checked", and a record
            // naming this kid grades `unchecked`, never `authored`. Only a runtime
            // with no SubtleCrypto lands here, and it can check no ML-DSA. A set of
            // candidates none of which is an AKP key of this alg and its key size
            // cannot match whatever the digest, so that stays unresolved.
            if (selection.digestUnavailable !== undefined) {
                if (eligible.length === 0)
                    return failAfterKid("envelope_key_unresolved", "no candidate key has the COSE Key Thumbprint in kid");
                return notChecked(`this runtime has no ${selection.digestUnavailable} digest`, eligible);
            }
            return failAfterKid("envelope_key_unresolved", "no candidate key has the COSE Key Thumbprint in kid");
        }
        const selected = selection.key;
        if (selected.kty !== KTY_AKP || selected.alg !== alg)
            return failAfterKid("envelope_key_mismatch", `the key kid selects is kty ${selected.kty} alg ${selected.alg}; alg ${alg} needs an AKP key with that alg`);
        let checker;
        try {
            const checked = await verifyWithKeyChecked(selected, alg, producerEnvelopeSigningBytes(protectedBytes, payload), signature);
            checker = checked.checker;
            if (!checked.valid) {
                const failed = failAfterKid("envelope_signature_invalid", `signature verification failed for alg ${alg}`);
                // The verifier that rejected it, when one ran.
                return checker === undefined ? failed : { ...failed, checker };
            }
        }
        catch (error) {
            if (error instanceof SignatureNotChecked)
                return notChecked(error.message, [selected]);
            if (error instanceof ComputationFailedError)
                unverified.set(error, {
                    alg,
                    kid: kidCopy,
                    publicKey: Uint8Array.from(selected.pub),
                });
            throw error;
        }
        return {
            ok: true,
            findings: [],
            capsuleId,
            publicKey: Uint8Array.from(selected.pub),
            alg,
            kid: kidCopy,
            ...(checker !== undefined && { checker }),
        };
    }
    catch (error) {
        rethrowComputationFailure(error);
        return fail("envelope_malformed", String(error));
    }
}
const plainObject = (value) => value !== null &&
    typeof value === "object" &&
    !Array.isArray(value) &&
    !(value instanceof JsonNumber);
/**
 * The Capsule ID a record declares by its `canonicalization_id`: `jcs`
 * commits every member but `capsule_id` and the local-only `signature` and
 * `key_id`. Any other value, the withdrawn `jcs-n` and an absent or null
 * member included, throws. So does any `digest_alg`: a declared one is never
 * SHA-256, and this package does not implement the CNSA 2.0 profile, whose ID
 * is a SHA-384 digest.
 */
async function recordCapsuleId(record) {
    if (record.canonicalization_id !== "jcs")
        throw new TypeError("cannot recompute this canonicalization_id");
    if (Object.hasOwn(record, "digest_alg"))
        throw new TypeError("digest_alg is not supported");
    const canonical = {};
    for (const [key, member] of Object.entries(record))
        if (key !== "capsule_id" && key !== "signature" && key !== "key_id")
            Object.defineProperty(canonical, key, {
                value: member,
                enumerable: true,
                writable: true,
                configurable: true,
            });
    return sha256Hex(jcs(canonical));
}
/** One or more hex digit pairs, in either case, with no whitespace. */
function digitPairs(value, member) {
    if (typeof value !== "string" || !/^(?:[0-9A-Fa-f]{2})+$/u.test(value))
        throw new TypeError(`${member} is not hex`);
    return hexToBytes(value.toLowerCase());
}
/**
 * Whether an ML-DSA record's `keyId` names the key of its envelope: it is
 * `kid`, or the thumbprint, under the hash its own length selects (SHA-384 for
 * -50 only), of one of `keys`, the keys `kid` may name. Undefined when this
 * runtime lacks the digest to tell.
 */
async function namesKey(keyId, kid, alg, keys) {
    if (equalBytes(keyId, kid))
        return true;
    // Two thumbprints of one key under one hash are equal.
    if (keyId.length === kid.length)
        return false;
    const hash = keyId.length === 32
        ? "SHA-256"
        : keyId.length === 48 && alg === ALG_MLDSA87
            ? "SHA-384"
            : undefined;
    if (hash === undefined)
        return false;
    for (const key of keys) {
        const print = await coseKeyThumbprint(key, hash);
        if (print === undefined)
            return undefined;
        if (equalBytes(print, keyId))
            return true;
    }
    return false;
}
/**
 * Grade a record's producer signature. `record.signature` is the hex Producer
 * Envelope and `record.key_id` the hex key identifier: the raw Ed25519 public
 * key for EdDSA (-8), a COSE Key Thumbprint of the ML-DSA key for -49 and -50
 * under the hash `key_id`'s own length selects, whichever `kid` uses (SHA-384
 * for -50 only), whose key the caller supplies in `keys`. The
 * envelope must verify with `key_id` bound to its key, over the Capsule ID
 * recomputed from the record's own content (`jcs`); a signed record that
 * declares a `digest_alg`, which this package does not implement, is
 * `invalid`. An ML-DSA envelope whose
 * `kid` no candidate matches (`envelope_key_unresolved`) is `unchecked` when
 * `key_id` could name that key: a check that could not run, never a pass. A
 * candidate of the wrong `kty` or `alg` (`envelope_key_mismatch`) is
 * `invalid`. The carried `capsule_id` is not read. `messages` is empty unless
 * `invalid` or `unchecked`. It rejects only with
 * {@link ComputationFailedError}: a computation failed, and `key_id` was not
 * already shown to name another key than the envelope's.
 */
export async function verifyRecordSignature(record, keys = []) {
    try {
        return await gradeRecordSignature(record, keys);
    }
    catch (error) {
        rethrowComputationFailure(error);
        // Input this verifier cannot read at all (nested beyond the stack, say)
        // is an invalid claim, never a rejected promise.
        return {
            verdict: "invalid",
            messages: [`unreadable record: ${errorText(error)}`],
        };
    }
}
/** Whether `keyId` certainly names another key than the envelope's. */
async function namesAnotherKey(keyId, { alg, kid, publicKey }) {
    if (alg === ALG_EDDSA)
        return !equalBytes(keyId, kid);
    if (publicKey === undefined)
        return false;
    try {
        const keys = [{ kty: KTY_AKP, alg, crv: 0, pub: publicKey }];
        return (await namesKey(keyId, kid, alg, keys)) === false;
    }
    catch (error) {
        if (error instanceof ComputationFailedError)
            return false;
        throw error;
    }
}
/** An error's text, never throwing (for an error that is not an Error). */
function errorText(error) {
    return error instanceof Error
        ? `${error.name}: ${error.message}`
        : typeof error;
}
/** A record's `capsule_id` for a message: the string, or its JSON type. */
function idText(record) {
    const id = record.capsule_id;
    if (typeof id === "string")
        return id;
    if (id === undefined)
        return "<none>";
    return `<${id === null ? "null" : Array.isArray(id) ? "array" : typeof id}>`;
}
/** The attached payload of a COSE_Sign1, as hex; "" when there is none. */
function envelopePayload(data) {
    try {
        const reader = new Reader(data);
        reader.byte();
        reader.length(4);
        reader.bytes();
        reader.byte();
        return Array.from(reader.bytes(), (b) => b.toString(16).padStart(2, "0")).join("");
    }
    catch {
        // verifyProducerEnvelope refuses the envelope itself.
        return "";
    }
}
async function gradeRecordSignature(record, keys) {
    if (!plainObject(record))
        return { verdict: "invalid", messages: ["not a JSON object"] };
    if (nestedTooDeep(record))
        return { verdict: "invalid", messages: ["record is nested too deeply"] };
    const id = idText(record);
    const hasSignature = Object.hasOwn(record, "signature"), hasKeyId = Object.hasOwn(record, "key_id");
    if (!hasSignature && !hasKeyId)
        return { verdict: "unclaimed", messages: [] };
    if (hasSignature !== hasKeyId)
        return {
            verdict: "invalid",
            messages: [
                `capsule_id=${id}: only one of signature/key_id present -- malformed producer envelope`,
            ],
        };
    let result;
    let keyId;
    try {
        const signature = digitPairs(record.signature, "signature");
        keyId = digitPairs(record.key_id, "key_id");
        // Without a Capsule ID, the envelope is still checked against the payload
        // it carries: what is wrong there is wrong for any Capsule ID.
        let capsuleId;
        let uncomputed;
        try {
            capsuleId = await recordCapsuleId(record);
        }
        catch (error) {
            if (!(error instanceof ComputationFailedError))
                throw error;
            uncomputed = error;
            capsuleId = envelopePayload(signature);
        }
        result = await verifyProducerEnvelope(capsuleId, signature, keys);
        // -8 names its key by the raw key itself; -49 and -50 by a thumbprint of it.
        const { alg, kid, publicKey } = result;
        let keyMatches = false;
        if (alg === ALG_EDDSA)
            keyMatches = publicKey !== undefined && equalBytes(publicKey, keyId);
        else if (alg !== undefined && kid !== undefined)
            keyMatches = await namesKey(keyId, kid, alg, publicKey === undefined
                ? (uncheckedKeys.get(result) ?? [])
                : [{ kty: KTY_AKP, alg, crv: 0, pub: publicKey }]);
        if (uncomputed !== undefined) {
            const wrong = !result.ok && result.signatureNotChecked === undefined;
            if (!wrong && keyMatches !== false)
                throw uncomputed;
        }
        if (result.ok && keyMatches === true)
            return { verdict: "authored", messages: [] };
        if (result.signatureNotChecked !== undefined && keyMatches !== false)
            return {
                verdict: "unchecked",
                messages: [
                    `capsule_id=${id}: signature not checked: ${result.signatureNotChecked}`,
                ],
            };
    }
    catch (error) {
        if (error instanceof ComputationFailedError) {
            // A key_id that names another key is wrong whether or not the signature
            // or the Capsule ID could be computed.
            const named = unverified.get(error);
            if (named !== undefined &&
                keyId !== undefined &&
                (await namesAnotherKey(keyId, named)))
                return {
                    verdict: "invalid",
                    messages: [
                        `capsule_id=${id}: key_id does not name the envelope's key`,
                    ],
                };
            throw error;
        }
        return {
            verdict: "invalid",
            messages: [
                `capsule_id=${id}: producer envelope malformed: ${errorText(error)}`,
            ],
        };
    }
    const first = result?.findings[0];
    // No candidate key: the signature could not be checked, which AAC -07 Key
    // discovery reports apart from an invalid one.
    if (first?.code === "envelope_key_unresolved" &&
        result?.kid !== undefined &&
        keyId !== undefined &&
        keyIdCouldBind(keyId, result.kid, kidAlgs.get(result)))
        return {
            verdict: "unchecked",
            messages: [
                `capsule_id=${id}: producer envelope key not resolved (${first.code}): ${first.detail}`,
            ],
            kid: Array.from(result.kid, (b) => b.toString(16).padStart(2, "0")).join(""),
        };
    if (first?.code === "envelope_key_mismatch")
        return {
            verdict: "invalid",
            messages: [
                `capsule_id=${id}: producer envelope key error (${first.code}): ${first.detail}`,
            ],
        };
    // An ML-DSA envelope that got as far as key selection names its kid.
    const kind = result?.kid !== undefined && result.alg !== ALG_EDDSA
        ? "ML-DSA"
        : "Ed25519";
    return {
        verdict: "invalid",
        messages: [
            `capsule_id=${id}: self-attested ${kind} signature does not verify against key_id`,
        ],
    };
}
//# sourceMappingURL=producer-envelope-verification.js.map