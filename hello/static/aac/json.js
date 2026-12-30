import { hexToBytes, producerPublicKeySpki } from "./producer-envelope-wire.js";
import { MAX_NESTING_DEPTH } from "./nesting.js";
import { sha256 } from "./sha256.js";
// ignoreBOM keeps a leading U+FEFF in the text, so it can be refused: a TextDecoder
// otherwise drops it, and a Capsule with a mark would read here but not in Go or Rust.
const utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const encoder = new TextEncoder();
const numberToken = /^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/;
/** A JSON number whose original spelling must survive parsing for validation. */
export class JsonNumber {
    raw;
    constructor(raw) {
        this.raw = raw;
    }
}
/** JCS cannot render a floating-point value in the AAC integer-only profile. */
export class JcsFloatError extends TypeError {
    path;
    constructor(path) {
        super(`float at ${path}`);
        this.path = path;
        this.name = "TypeError";
    }
}
/** JCS cannot render an integer outside JavaScript's exactly safe range. */
export class JcsUnsafeIntegerError extends TypeError {
    path;
    constructor(path) {
        super(`unsafe integer at ${path}`);
        this.path = path;
        this.name = "TypeError";
    }
}
/** Distinguish JSON objects from arrays and lossless number wrappers. */
export function asJsonObject(value) {
    return value !== null &&
        typeof value === "object" &&
        !Array.isArray(value) &&
        !(value instanceof JsonNumber)
        ? value
        : undefined;
}
/** AAC SHA-256 identifiers use exactly 64 lowercase hexadecimal digits. */
export function isHex64(value) {
    return typeof value === "string" && /^[0-9a-f]{64}$/u.test(value);
}
/**
 * Add an own enumerable member. Plain assignment would treat a member named
 * `__proto__` as the object's prototype and drop it from the value.
 */
export function setMember(target, key, value) {
    Object.defineProperty(target, key, {
        value,
        writable: true,
        enumerable: true,
        configurable: true,
    });
}
/**
 * The text of a JSON document held as bytes (vectors/json-encoding/, #1043): UTF-8 with no
 * byte order mark. Invalid UTF-8 and a leading mark (EF BB BF) throw a SyntaxError; a mark
 * inside a string is ordinary text. UTF-16 and UTF-32 with a mark are not UTF-8 and throw
 * here; without a mark they are valid UTF-8 holding NULs, which the JSON parse after this
 * call refuses.
 */
export function utf8JsonText(bytes) {
    let text;
    try {
        text = utf8.decode(bytes);
    }
    catch (error) {
        throw new SyntaxError(`invalid UTF-8: ${String(error)}`);
    }
    if (text.charCodeAt(0) === 0xfeff)
        throw new SyntaxError("JSON text starts with a byte order mark");
    return text;
}
/** Decode strict JSON without losing number spelling or accepting duplicate names. */
export function decodeStrictJson(input, options = {}) {
    let text;
    if (typeof input === "string") {
        if (input.charCodeAt(0) === 0xfeff)
            throw new SyntaxError("JSON text starts with a byte order mark");
        text = input;
    }
    else {
        text = utf8JsonText(input);
    }
    let offset = 0;
    const ws = () => {
        while (text[offset] === " " ||
            text[offset] === "\t" ||
            text[offset] === "\n" ||
            text[offset] === "\r")
            offset += 1;
    };
    /** One value, enclosed by `depth` objects and arrays. */
    const parse = (depth) => {
        ws();
        const c = text[offset];
        if (c === '"')
            return parseString();
        if ((c === "{" || c === "[") && depth >= MAX_NESTING_DEPTH)
            throw new SyntaxError(`JSON nesting exceeds ${MAX_NESTING_DEPTH}`);
        if (c === "{") {
            offset += 1;
            const value = {};
            const seen = new Set();
            ws();
            if (text[offset] === "}") {
                offset += 1;
                return value;
            }
            while (true) {
                ws();
                if (text[offset] !== '"')
                    throw new SyntaxError(`object name expected at byte ${offset}`);
                const key = parseString();
                if (seen.has(key) && !options.lastDuplicateWins)
                    throw new SyntaxError(`duplicate object name ${JSON.stringify(key)}`);
                seen.add(key);
                ws();
                if (text[offset] !== ":")
                    throw new SyntaxError(`':' expected at byte ${offset}`);
                offset += 1;
                setMember(value, key, parse(depth + 1));
                ws();
                if (text[offset] === "}") {
                    offset += 1;
                    return value;
                }
                if (text[offset] !== ",")
                    throw new SyntaxError(`',' expected at byte ${offset}`);
                offset += 1;
            }
        }
        if (c === "[") {
            offset += 1;
            const value = [];
            ws();
            if (text[offset] === "]") {
                offset += 1;
                return value;
            }
            while (true) {
                value.push(parse(depth + 1));
                ws();
                if (text[offset] === "]") {
                    offset += 1;
                    return value;
                }
                if (text[offset] !== ",")
                    throw new SyntaxError(`',' expected at byte ${offset}`);
                offset += 1;
            }
        }
        for (const [token, value] of [
            ["true", true],
            ["false", false],
            ["null", null],
        ]) {
            if (text.startsWith(token, offset)) {
                offset += token.length;
                return value;
            }
        }
        const match = numberToken.exec(text.slice(offset));
        if (match !== null) {
            offset += match[0].length;
            return new JsonNumber(match[0]);
        }
        throw new SyntaxError(`JSON value expected at byte ${offset}`);
    };
    const parseString = () => {
        const start = offset;
        offset += 1;
        while (offset < text.length) {
            const c = text[offset];
            if (c === '"') {
                offset += 1;
                const value = JSON.parse(text.slice(start, offset));
                for (let i = 0; i < value.length; i += 1) {
                    const unit = value.charCodeAt(i);
                    if (unit >= 0xd800 && unit <= 0xdbff) {
                        const next = value.charCodeAt(++i);
                        if (!(next >= 0xdc00 && next <= 0xdfff))
                            throw new SyntaxError("unpaired high surrogate");
                    }
                    else if (unit >= 0xdc00 && unit <= 0xdfff)
                        throw new SyntaxError("unpaired low surrogate");
                }
                return value;
            }
            if (c === "\\") {
                offset += 2;
                continue;
            }
            if (c === undefined || c.charCodeAt(0) < 0x20)
                throw new SyntaxError(`invalid JSON string at byte ${offset}`);
            offset += 1;
        }
        throw new SyntaxError("unterminated JSON string");
    };
    const value = parse(0);
    ws();
    if (offset !== text.length)
        throw new SyntaxError(`trailing data at byte ${offset}`);
    return value;
}
function assertString(value) {
    for (let i = 0; i < value.length; i += 1) {
        const unit = value.charCodeAt(i);
        if (unit >= 0xd800 && unit <= 0xdbff) {
            const next = value.charCodeAt(++i);
            if (!(next >= 0xdc00 && next <= 0xdfff))
                throw new TypeError("unpaired high surrogate");
        }
        else if (unit >= 0xdc00 && unit <= 0xdfff)
            throw new TypeError("unpaired low surrogate");
    }
}
function renderString(value) {
    assertString(value);
    return JSON.stringify(value);
}
const lineBreaking = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/gu;
/**
 * A member name as one step of an error's path, as Go and Rust write it:
 * `.name`, or, for a name that would read as something else (empty, or holding
 * a path character, a control character or a line separator), a quoted and
 * escaped `["..."]`, so that the path names one field on one line.
 */
function keyStep(key) {
    if (key !== "" && !/[.[\]"\\]/u.test(key) && key.search(lineBreaking) < 0)
        return `.${key}`;
    // JSON.stringify escapes below U+0020 only.
    const quoted = JSON.stringify(key).replace(lineBreaking, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`);
    return `[${quoted}]`;
}
/** The path of a refused value, built only when it is refused. */
function pathOf(steps) {
    return `$${steps.map((s) => (typeof s === "number" ? `[${s}]` : keyStep(s))).join("")}`;
}
function render(value, steps, seen, depth) {
    if (value === null)
        return "null";
    if (typeof value === "boolean")
        return value ? "true" : "false";
    if (typeof value === "string")
        return renderString(value);
    if (value instanceof JsonNumber) {
        if (/[.eE]/u.test(value.raw))
            throw new JcsFloatError(pathOf(steps));
        const integer = BigInt(value.raw);
        if (integer > BigInt(Number.MAX_SAFE_INTEGER) ||
            integer < BigInt(Number.MIN_SAFE_INTEGER))
            throw new JcsUnsafeIntegerError(pathOf(steps));
        return integer === 0n ? "0" : value.raw;
    }
    if (typeof value === "number") {
        if (!Number.isFinite(value) || !Number.isInteger(value))
            throw new JcsFloatError(pathOf(steps));
        if (!Number.isSafeInteger(value))
            throw new JcsUnsafeIntegerError(pathOf(steps));
        return Object.is(value, -0) ? "0" : String(value);
    }
    if (typeof value !== "object" || value === undefined)
        throw new TypeError(`unsupported JSON value at ${pathOf(steps)}`);
    if (depth >= MAX_NESTING_DEPTH)
        throw new TypeError(`JSON nesting exceeds ${MAX_NESTING_DEPTH}`);
    if (seen.has(value))
        throw new TypeError(`cyclic JSON value at ${pathOf(steps)}`);
    seen.add(value);
    try {
        if (Array.isArray(value)) {
            for (let i = 0; i < value.length; i += 1)
                if (!(i in value))
                    throw new TypeError(`sparse array at ${pathOf(steps)}[${i}]`);
            const items = value.map((item, i) => {
                steps.push(i);
                const out = render(item, steps, seen, depth + 1);
                steps.pop();
                return out;
            });
            return `[${items.join(",")}]`;
        }
        const proto = Object.getPrototypeOf(value);
        if (proto !== Object.prototype && proto !== null)
            throw new TypeError(`non-plain object at ${pathOf(steps)}`);
        const record = value;
        const keys = Object.keys(record).sort();
        const members = keys.map((key) => {
            steps.push(key);
            const out = `${renderString(key)}:${render(record[key], steps, seen, depth + 1)}`;
            steps.pop();
            return out;
        });
        return `{${members.join(",")}}`;
    }
    finally {
        seen.delete(value);
    }
}
/** RFC 8785 JCS bytes for the AAC integer-only profile. */
export function jcs(value) {
    return encoder.encode(render(value, [], new Set(), 0));
}
/**
 * Thrown in place of a verification result when the runtime has no SHA-256:
 * nothing could be checked, which is not a failed check.
 */
export class Sha256UnavailableError extends Error {
    constructor() {
        super("no SHA-256 implementation is available in this runtime");
        this.name = "Sha256UnavailableError";
    }
}
/**
 * A platform computation (a WebCrypto call) was rejected, so a check did not
 * run. It says nothing about the record: it is neither a pass nor a failure.
 *
 * The verification entry points (`verifyClass1`, `verifyStore`,
 * `verifyRecordSignature`, `verifyProducerEnvelope`, `verifyBundle`,
 * `verifyDisclosureEnvelope`) reject with it when nothing else already proves
 * the input invalid. When something does, they return that negative verdict,
 * and what could not be computed is never reported as a pass or a failure.
 * So a returned pass means every computation it rests on ran, and a returned failure is
 * proven without the one that did not.
 */
export class ComputationFailedError extends Error {
    operation;
    constructor(
    /** The platform call that was rejected. */
    operation, cause) {
        super(`${operation} could not be computed: ${cause instanceof Error ? `${cause.name}: ${cause.message}` : typeof cause}`, { cause });
        this.operation = operation;
        this.name = "ComputationFailedError";
    }
}
/**
 * A platform call whose rejection is a {@link ComputationFailedError}. A
 * DataError (about the input) and a NotSupportedError (the runtime has no
 * such algorithm) are answers, not failures, and pass through. A digest has
 * no answer to give about its input, so a digest call passes no `answers`.
 */
export async function platformCall(operation, run, answers = ["DataError", "NotSupportedError"]) {
    try {
        return await run();
    }
    catch (error) {
        if (answers.includes(errorName(error)))
            throw error;
        throw new ComputationFailedError(operation, error);
    }
}
/** For a catch that turns errors into a verdict: lets a failed computation through. */
export function rethrowComputationFailure(error) {
    if (error instanceof ComputationFailedError)
        throw error;
}
/** The computations that failed during one verification. */
export class Computations {
    #failure;
    /** The `capsule_id` of each record whose identity could not be computed. */
    uncomputedRecords = new Set();
    /** The first failure, or undefined while every computation has run. */
    get failure() {
        return this.#failure;
    }
    /** `run`'s result, or `fallback` when a computation in it failed. */
    async attempt(run, fallback) {
        try {
            return await run();
        }
        catch (error) {
            if (!(error instanceof ComputationFailedError))
                throw error;
            this.record(error);
            return fallback;
        }
    }
    record(error) {
        this.#failure ??= error;
    }
    /** Rejects when a computation failed and nothing else is proven wrong. */
    rejectUnless(proven) {
        if (this.#failure !== undefined && !proven)
            throw this.#failure;
    }
}
/** The `name` of a rejection, when it has one. */
export const errorName = (error) => error?.name;
let sha256Fallback = true;
/**
 * Switch the plain SHA-256 off (false) or back on (true). A test hook: it
 * stands in for a runtime with neither WebCrypto nor the fallback, so the
 * "unable to verify in this viewer" state can be exercised.
 */
export function setSha256FallbackForTesting(enabled) {
    sha256Fallback = enabled;
}
function webCrypto() {
    const subtle = globalThis.crypto
        ?.subtle;
    return typeof subtle?.digest === "function" ? subtle : undefined;
}
export function digestCapability() {
    if (webCrypto() !== undefined)
        return "webcrypto";
    return sha256Fallback ? "fallback" : "none";
}
// RFC 8032 section 7.1, test 1: a valid Ed25519 public key to probe with.
const PROBE_KEY = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
const ed25519Probes = new WeakMap();
/**
 * Whether this runtime can check an Ed25519 signature: it has SubtleCrypto
 * (the only Ed25519 verifier here) and that SubtleCrypto accepts an Ed25519
 * key. The answer is cached per SubtleCrypto. A signature this runtime
 * cannot check is not checked in this viewer, never failed.
 */
export async function probeEd25519() {
    const subtle = webCrypto();
    if (subtle === undefined)
        return false;
    let supported = ed25519Probes.get(subtle);
    if (supported === undefined) {
        try {
            await subtle.importKey("spki", producerPublicKeySpki(hexToBytes(PROBE_KEY)), { name: "Ed25519" }, false, ["verify"]);
            supported = true;
        }
        catch (error) {
            // NotSupportedError and DataError are answers; anything else is a call
            // that failed, which is not remembered.
            const reason = errorName(error);
            if (reason !== "NotSupportedError" && reason !== "DataError")
                throw new ComputationFailedError("Ed25519 key import", error);
            supported = reason === "DataError";
        }
        ed25519Probes.set(subtle, supported);
    }
    return supported;
}
/**
 * The synchronous reading of {@link probeEd25519}: false without
 * SubtleCrypto or once a probe found no Ed25519, true otherwise.
 * `buildVerifiedBundleContext` runs the probe, so a reader of a built
 * context gets the probed answer.
 */
export function ed25519Available() {
    const subtle = webCrypto();
    return subtle !== undefined && ed25519Probes.get(subtle) !== false;
}
const mldsaProbes = new WeakMap();
let mldsaFallbackFailed = false;
/**
 * The pure-JavaScript ML-DSA verifier (`@noble/post-quantum`, verification
 * only, not independently audited), loaded on first use so a runtime whose
 * WebCrypto checks ML-DSA never fetches it. Undefined when it cannot be
 * loaded (a blocked import, a failing module); a failure is not final, so a
 * later call tries again. The module system caches a successful import.
 */
export async function loadMlDsaFallback() {
    try {
        const noble = await import("@noble/post-quantum/ml-dsa.js");
        const dsa65 = noble.ml_dsa65;
        const dsa87 = noble.ml_dsa87;
        // The empty context, as the native path uses.
        mldsaFallbackFailed = false;
        return new Map([
            [-49, (sig, msg, pub) => dsa65.verify(sig, msg, pub)],
            [-50, (sig, msg, pub) => dsa87.verify(sig, msg, pub)],
        ]);
    }
    catch {
        mldsaFallbackFailed = true;
        return undefined;
    }
}
/**
 * Whether this runtime's own WebCrypto can check an ML-DSA-65 and an
 * ML-DSA-87 signature, which a Producer Envelope with alg -49 or -50 needs:
 * SubtleCrypto accepts a raw ML-DSA public key (Node from 24.7; most browsers
 * have no ML-DSA yet). The answer is cached per SubtleCrypto. This is the
 * native path alone; {@link probeMlDsa} also counts the JavaScript fallback.
 */
export async function probeMlDsaNative() {
    const subtle = webCrypto();
    if (subtle === undefined)
        return false;
    let supported = mldsaProbes.get(subtle);
    if (supported === undefined) {
        supported = true;
        for (const [name, size] of [
            ["ML-DSA-65", 1952],
            ["ML-DSA-87", 2592],
        ]) {
            try {
                await subtle.importKey(
                // The DOM typings do not list the "raw-public" format yet.
                "raw-public", new Uint8Array(size), { name }, false, ["verify"]);
            }
            catch (error) {
                // A DataError means ML-DSA is there and rejected the all-zero key;
                // a TypeError (Node 22: no raw-public format) or a NotSupportedError
                // means it is not.
                const reason = errorName(error);
                if (reason === "NotSupportedError" || reason === "TypeError")
                    supported = false;
                else if (reason !== "DataError")
                    throw new ComputationFailedError(`${name} key import`, error);
            }
        }
        mldsaProbes.set(subtle, supported);
    }
    return supported;
}
/**
 * Whether this runtime can check an ML-DSA-65 and an ML-DSA-87 signature:
 * through its own WebCrypto (used first, see {@link probeMlDsaNative}) or,
 * where that has no ML-DSA (Safari, iOS), through the pure-JavaScript
 * fallback in `@noble/post-quantum`, which is not independently audited. A
 * signature neither path can check, such as one whose fallback cannot be
 * loaded, is reported as not checked (`signatureNotChecked` on the envelope
 * result, the `unchecked` record verdict), never as a failed signature.
 */
export async function probeMlDsa() {
    if (await probeMlDsaNative())
        return true;
    return (await loadMlDsaFallback()) !== undefined;
}
/**
 * The synchronous reading of {@link probeMlDsa}, as {@link ed25519Available}
 * reads its probe: false only once a probe found neither WebCrypto ML-DSA nor
 * a loadable fallback, true otherwise (including before the first probe).
 */
export function mldsaAvailable() {
    const subtle = webCrypto();
    if (subtle !== undefined && mldsaProbes.get(subtle) !== false)
        return true;
    return !mldsaFallbackFailed;
}
/**
 * SHA-256 with the platform WebCrypto implementation, or the plain one
 * where the page has no SubtleCrypto. Throws {@link Sha256UnavailableError}
 * when neither is available, and {@link ComputationFailedError} when
 * WebCrypto rejects the call.
 */
export async function sha256Hex(value) {
    const subtle = webCrypto();
    let digest;
    if (subtle !== undefined)
        digest = new Uint8Array(await platformCall("SHA-256 digest", () => subtle.digest("SHA-256", value), []));
    else if (sha256Fallback)
        digest = sha256(value);
    else
        throw new Sha256UnavailableError();
    return Array.from(digest, (byte) => byte.toString(16).padStart(2, "0")).join("");
}
export async function jsonDigest(value) {
    return sha256Hex(jcs(value));
}
//# sourceMappingURL=json.js.map