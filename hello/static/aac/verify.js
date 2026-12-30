import { digestFormError, isReferenceDigest, declaredRetention, referenceFindings, } from "./references.js";
import { domainValues, provenanceValues, registries as known, } from "./registries.js";
import { asJsonObject, ComputationFailedError, Computations, isHex64, decodeStrictJson, JcsFloatError, JcsUnsafeIntegerError, jcs, JsonNumber, setMember, sha256Hex, } from "./json.js";
import { MAX_NESTING_DEPTH } from "./nesting.js";
export { asJsonObject, decodeStrictJson, jcs, JcsFloatError, JcsUnsafeIntegerError, JsonNumber, jsonDigest, sha256Hex, } from "./json.js";
const object = asJsonObject;
/** Decode a Capsule as a strict JSON object. */
export function decodeCapsuleJson(data) {
    const value = decodeStrictJson(data);
    const result = object(value);
    if (result === undefined)
        throw new TypeError("Capsule is not a JSON object");
    return result;
}
/**
 * Recompute a format-4 signer-independent Capsule ID. A Capsule that declares a
 * `digest_alg` is refused: this package implements none (§5.1).
 */
export async function computeCapsuleId(capsule) {
    if (capsule.format_version !== "4")
        throw new TypeError('format_version must be "4"');
    if (!("canonicalization_id" in capsule))
        throw new TypeError("canonicalization_id is required");
    const copy = {};
    const declared = capsule.canonicalization_id;
    if (declared !== undefined && typeof declared !== "string")
        throw new TypeError("canonicalization_id must be a string");
    if (declared !== undefined && declared !== "jcs")
        throw new TypeError(`unsupported canonicalization_id ${JSON.stringify(declared)}`);
    if (Object.hasOwn(capsule, "digest_alg"))
        throw new TypeError(`unsupported digest_alg ${JSON.stringify(capsule.digest_alg)}`);
    for (const [key, value] of Object.entries(capsule)) {
        if (key === "capsule_id" || key === "signature" || key === "key_id")
            continue;
        setMember(copy, key, value);
    }
    return sha256Hex(jcs(copy));
}
/**
 * At most this many `float_in_digest_field` (and, separately,
 * `unsafe_integer_in_digest_field`) findings are reported; the verdict needs
 * only one. Each quotes at most `MAX_PATH_CHARS` code points of its path, then
 * `...`. The Python, Go and Rust verifiers use the same limits.
 */
const MAX_PATH_FINDINGS = 64;
const MAX_PATH_CHARS = 256;
/** Code point order: the Rust and Go byte order, unlike `sort()`'s UTF-16. */
function byCodePoint(a, b) {
    const n = Math.min(a.length, b.length);
    for (let i = 0; i < n; i++) {
        const x = a.codePointAt(i);
        const y = b.codePointAt(i);
        if (x !== y)
            return x - y;
        if (x > 0xffff)
            i++;
    }
    return a.length - b.length;
}
/**
 * What JCS refuses about a number: a JsonNumber by its spelling, and a plain
 * number, which only a caller's own object can hold, by its value.
 */
function numberFault(value) {
    if (value instanceof JsonNumber) {
        if (/[.eE]/u.test(value.raw))
            return "float";
        // Not a number's spelling, so JCS has none for it either.
        if (!/^-?\d+$/u.test(value.raw))
            return null;
        const integer = BigInt(value.raw);
        return integer > 9007199254740991n || integer < -9007199254740991n
            ? "unsafe"
            : null;
    }
    if (!Number.isInteger(value))
        return "float";
    return Number.isSafeInteger(value) ? null : "unsafe";
}
/**
 * The first `limit` JSON paths of a number with `fault`, object members in
 * code point order of their keys, each cut to `maxChars` code points followed
 * by `...`. The walk keeps only each open container's step: a path is written
 * only for a number that matches, so the work is linear in the input plus the
 * paths returned. It recurses and visits every member, even past `limit`;
 * verifyClass1 refuses input nested more than MAX_NESTING_DEPTH levels deep
 * before it runs.
 */
function pathFind(value, fault, limit, maxChars) {
    const out = [];
    const steps = [];
    const walk = (node) => {
        if (typeof node === "number" || node instanceof JsonNumber) {
            if (out.length < limit && numberFault(node) === fault)
                out.push(joinPath(steps, maxChars));
            return;
        }
        if (Array.isArray(node)) {
            for (let index = 0; index < node.length; index++) {
                steps.push(index);
                walk(node[index]);
                steps.pop();
            }
            return;
        }
        const record = object(node);
        if (record === undefined)
            return;
        for (const key of Object.keys(record).sort(byCodePoint)) {
            steps.push(key);
            walk(record[key]);
            steps.pop();
        }
    };
    walk(value);
    return out;
}
/** `a.b[0]` from its steps; past `maxChars` code points the rest is dropped and `...` marks the cut. */
function joinPath(steps, maxChars) {
    let text = "";
    let room = maxChars;
    for (const step of steps) {
        const piece = typeof step === "number" ? `[${step}]` : text === "" ? step : `.${step}`;
        for (const ch of piece) {
            if (room === 0)
                return `${text}...`;
            text += ch;
            room--;
        }
    }
    return text === "" ? "<root>" : text;
}
const v4IrreversibilityClasses = known.irreversibility_class;
/** Report membership in the AAC draft-04 irreversibility seed registry. */
export function isV4IrreversibilityClass(value) {
    return v4IrreversibilityClasses.has(value);
}
/**
 * String-typed block members, in check-1 emission order. The top-level
 * epoch_id and decision_id are checked the same way, just before these.
 * disposition.authority is not here: §5.4 types it only as "an opaque
 * reference", not as a string.
 */
const STRING_MEMBERS = [
    ["disposition", "decision"],
    ["disposition", "verdict_class"],
    ["effect", "status"],
    ["effect", "type"],
    ["effect", "irreversibility_class"],
    ["effect", "effect_attestation"],
    ["effect", "external_ref"],
    ["chain", "relation"],
    ["cross_party", "correlator"],
    ["assurance", "effect_mode"],
    ["assurance", "attestation_mode"],
    ["assurance", "ledger_mode"],
    ["assurance", "cross_party_rung"],
    ["provenance_mode", "source_asserted_at"],
    ["provenance_mode", "import_batch"],
    ["provenance_mode", "imported_at"],
];
/**
 * Parent verdict classes whose supersedes child is bound to the parent's
 * action (§5.4.4 deferral binding rule): the open-item classes plus expired.
 */
const DEFERRAL_BINDING_PARENT_CLASSES = new Set([
    "deferred",
    "needs_decision",
    "hitl_dispatched",
    "escalated",
    "blocked",
    "expired",
]);
/** The check-6 error codes of the deferral binding rule; a child carrying any of them does not close its parent (§5.4.4). */
const DEFERRAL_BINDING_CODES = new Set([
    "supersedes_action_mismatch",
    "supersedes_effect_type_mismatch",
    "supersedes_request_digest_mismatch",
]);
function verdictClassOf(capsule) {
    return object(capsule.disposition)?.verdict_class;
}
/**
 * The first of `candidates` that recomputes to id under check 2's profile and
 * digest. A carried capsule_id alone never selects a Capsule, so a forged copy
 * cannot stand in for the real one (§5.4.4).
 */
async function recomputing(candidates, id) {
    let failure;
    for (const entry of candidates) {
        const copied = ownCopy(entry);
        const candidate = copied === TOO_DEEP ? undefined : object(copied);
        if (candidate?.format_version !== "4" ||
            candidate.canonicalization_id !== "jcs")
            continue;
        try {
            if ((await computeCapsuleId(candidate)) === id)
                return candidate;
        }
        catch (error) {
            // An uncomputable candidate is not the parent. One whose digest failed
            // may be: no verdict on the parent unless another candidate is it.
            if (error instanceof ComputationFailedError)
                failure = error;
        }
    }
    if (failure !== undefined)
        throw failure;
    return undefined;
}
/**
 * A store read by `capsule_id` for check 6 and every later use of a chain
 * parent, built once per call. An object entry is the parent only when its
 * `capsule_id` recomputes from its content; its other findings are its own
 * result's. A bare id string is accepted as asserted by the caller.
 */
class StoreIndex {
    #objects = new Map();
    #asserted = new Set();
    #checked = new Map();
    constructor(store) {
        for (const item of store) {
            if (typeof item === "string") {
                this.#asserted.add(item);
                continue;
            }
            const entry = object(item);
            const id = entry?.capsule_id;
            if (entry === undefined || typeof id !== "string")
                continue;
            const same = this.#objects.get(id);
            if (same === undefined)
                this.#objects.set(id, [entry]);
            else
                same.push(entry);
        }
    }
    /** The first object entry that recomputes to `id`. Each id is checked once. */
    capsule(id) {
        let found = this.#checked.get(id);
        if (found === undefined) {
            found = recomputing(this.#objects.get(id) ?? [], id);
            this.#checked.set(id, found);
        }
        return found;
    }
    /**
     * Undefined when `id` resolves, else the check-6 error code:
     * `chain_parent_invalid` when the store holds it only as objects that do not
     * recompute to it, `chain_parent_missing` when it does not name it.
     */
    async parentError(id) {
        if (this.#asserted.has(id) || (await this.capsule(id)) !== undefined)
            return undefined;
        return this.#objects.has(id)
            ? "chain_parent_invalid"
            : "chain_parent_missing";
    }
}
/**
 * The Effect Record farthest up the bound path from parent (§5.4.4), and
 * whether the walk reached the end of that path. The walk is incomplete when an
 * earlier Capsule is known only by an identifier or does not recompute.
 */
async function effectAnchor(parent, index) {
    const seen = new Set();
    let anchor;
    let node = parent;
    for (;;) {
        const vc = verdictClassOf(node);
        if (typeof vc !== "string" || !DEFERRAL_BINDING_PARENT_CLASSES.has(vc))
            break;
        const effect = object(node.effect);
        if (effect !== undefined)
            anchor = effect;
        const chain = object(node.chain);
        const up = chain?.parent_capsule_id;
        if (chain?.relation !== "supersedes" ||
            typeof up !== "string" ||
            seen.has(up))
            break;
        seen.add(up);
        const upper = await index.capsule(up);
        if (upper === undefined)
            return { anchor, complete: false };
        node = upper;
    }
    return { anchor, complete: true };
}
/**
 * The §5.4.4 deferral binding rule for a supersedes child over parent. It runs
 * only when the parent's verdict_class is an open-item class or expired, and
 * compares only string values; a mistyped field is already a check-1 failure
 * on the Capsule that carries it.
 */
async function deferralBindingFindings(capsule, parent, index) {
    const parentClass = verdictClassOf(parent);
    if (typeof parentClass !== "string" ||
        !DEFERRAL_BINDING_PARENT_CLASSES.has(parentClass))
        return [];
    const findings = [];
    const parentAction = parent.action_id;
    if (typeof parentAction === "string" && capsule.action_id !== parentAction)
        findings.push({
            code: "supersedes_action_mismatch",
            detail: `supersedes over a ${parentClass} parent MUST carry the parent's action_id ${JSON.stringify(parentAction)} (§5.4.4 deferral binding rule)`,
            severity: "error",
            check: 6,
        });
    const childEffect = object(capsule.effect);
    if (verdictClassOf(capsule) !== "executed" && childEffect === undefined)
        return findings;
    const { anchor, complete } = await effectAnchor(parent, index);
    if (!complete) {
        findings.push({
            code: "deferral_binding_not_evaluated",
            detail: "an earlier Capsule on the bound supersedes path is in the store only as an identifier or does not recompute; the effect binding was not evaluated (§5.4.4)",
            severity: "info",
            check: 6,
        });
        return findings;
    }
    if (anchor === undefined)
        return findings;
    const anchorType = anchor.type;
    if (typeof anchorType === "string" && childEffect?.type !== anchorType)
        findings.push({
            code: "supersedes_effect_type_mismatch",
            detail: `effect.type MUST equal ${JSON.stringify(anchorType)}, the first Effect Record up the supersedes chain (§5.4.4 deferral binding rule)`,
            severity: "error",
            check: 6,
        });
    const anchorRequest = anchor.request_digest;
    if (typeof anchorRequest === "string" &&
        childEffect?.request_digest !== anchorRequest)
        findings.push({
            code: "supersedes_request_digest_mismatch",
            detail: `effect.request_digest MUST equal ${anchorRequest}, the first Effect Record up the supersedes chain (§5.4.4 deferral binding rule)`,
            severity: "error",
            check: 6,
        });
    return findings;
}
/**
 * AAC Class 1 verification. It returns a structured result, and rejects only
 * with {@link ComputationFailedError}: a computation failed and no error
 * finding stands without it.
 *
 * `store` is what check 6 resolves the chain parent in. An object in it counts
 * as the parent only when its `capsule_id` recomputes from its content
 * (`chain_parent_invalid` otherwise). A bare id string in the store is
 * accepted as asserted by the caller. A store given as a Set carries ids only,
 * so the deferral binding rule (§5.4.4), which reads the parent Capsule, is
 * reported as not evaluated.
 */
export async function verifyClass1(capsule, store, extensions = {}) {
    return settled(await class1(capsule, store === undefined ? undefined : new StoreIndex(store), extensions));
}
/**
 * {@link verifyClass1} for a verifier that nests it and decides about a failed
 * computation itself: it never rejects for one. `result` leaves out whatever
 * depends on the failed computation.
 *
 * @internal
 */
export async function verifyClass1Outcome(capsule) {
    return class1(capsule, undefined, {});
}
/** The result, unless a computation failed and no error stands without it. */
function settled({ result, failure }) {
    if (failure !== undefined &&
        !result.findings.some((finding) => finding.severity === "error"))
        throw failure;
    return result;
}
/** A value nested more than {@link MAX_NESTING_DEPTH} levels deep, or in itself. */
const TOO_DEEP = Symbol("too deep");
/**
 * A copy of `value` from its own members, each read once, so that every check
 * and the Capsule ID see the same record whatever the caller's object does.
 * Its objects have no prototype, so an inherited member is an absent one. What
 * JCS refuses stays refusable: a hole in an array stays a hole, and a nested
 * class instance keeps a prototype of its own.
 */
function ownCopy(value) {
    const copy = (node, depth) => {
        if (node instanceof JsonNumber)
            return new JsonNumber(node.raw);
        if (node === null || typeof node !== "object")
            return node;
        if (depth >= MAX_NESTING_DEPTH)
            throw TOO_DEEP;
        if (Array.isArray(node)) {
            const items = [];
            items.length = node.length;
            for (let i = 0; i < items.length; i++)
                if (i in node)
                    items[i] = copy(node[i], depth + 1);
            return items;
        }
        const proto = Object.getPrototypeOf(node);
        const plain = depth === 0 || proto === Object.prototype || proto === null;
        const out = Object.create(plain ? null : {});
        for (const key of Object.keys(node))
            setMember(out, key, copy(node[key], depth + 1));
        return out;
    };
    try {
        return copy(value, 0);
    }
    catch (error) {
        if (error === TOO_DEEP)
            return TOO_DEEP;
        throw error;
    }
}
/** {@link verifyClass1} over an index already built from the store. */
async function class1(capsule, index, extensions) {
    const computations = new Computations();
    const findings = [];
    const add = (code, detail, check, severity = "error") => {
        findings.push(check === undefined
            ? { code, detail, severity }
            : { code, detail, severity, check });
    };
    // Refused before any check walks it, as Go, Python and Rust refuse it.
    const record = ownCopy(capsule);
    if (record === TOO_DEEP)
        return {
            result: {
                ok: false,
                findings: [
                    {
                        code: "verifier_internal_error",
                        detail: "Capsule is nested too deeply or contains itself",
                        severity: "error",
                    },
                ],
                assurance: {},
            },
        };
    const top = object(record);
    if (top === undefined)
        return {
            result: {
                ok: false,
                findings: [
                    {
                        code: "not_an_object",
                        detail: "Capsule is not a JSON object",
                        severity: "error",
                        check: 1,
                    },
                ],
                assurance: {},
            },
        };
    const retention = declaredRetention(top);
    // Keep external-reference diagnostics within their existing check groups.
    const references = referenceFindings(top, new Set([
        ...known.citation_purpose,
        ...(extensions.citation_purpose ?? []),
    ]));
    for (const field of [
        "spec_version",
        "format_version",
        "capsule_id",
        "action_id",
        "action_type",
        "operator",
        "developer",
        "timestamp",
    ]) {
        if (!(field in top))
            add("missing_required_field", `${field} is REQUIRED (§5.1)`, 1);
        else if (typeof top[field] !== "string")
            add("field_not_string", `${field} MUST be a string (§5.1)`, 1);
    }
    const declaresDigestAlg = Object.hasOwn(top, "digest_alg");
    if (typeof top.capsule_id === "string" &&
        !declaresDigestAlg &&
        !isHex64(top.capsule_id))
        add("capsule_id_malformed", "capsule_id MUST be 64 lowercase hex (§5.1)", 1);
    if (typeof top.action_type === "string" &&
        top.action_type !== "fyi" &&
        top.action_type !== "decide")
        add("action_type_invalid", "action_type MUST be 'fyi' or 'decide' (§5.1)", 1);
    if (typeof top.format_version === "string") {
        if (top.format_version === "4" && top.canonicalization_id !== "jcs")
            add(!("canonicalization_id" in top)
                ? "canonicalization_id_missing"
                : typeof top.canonicalization_id === "string"
                    ? "canonicalization_profile_mismatch"
                    : "canonicalization_id_not_string", 'format_version "4" REQUIRES canonicalization_id="jcs" (§5.1)', 1);
        else if (top.format_version === "4" && declaresDigestAlg)
            add("digest_alg_unsupported", "digest_alg is not implemented by this verifier (§5.1, CNSA 2.0 profile)", 1);
        else if (top.format_version !== "4")
            add("unsupported_format_version", `format_version ${JSON.stringify(top.format_version)} is not supported; expected "4" (§5.1)`, 1);
    }
    for (const field of [
        "effect",
        "assurance",
        "disposition",
        "chain",
        "cross_party",
        "self_reported_reasoning",
        "provenance_mode",
    ])
        if (field in top && object(top[field]) === undefined)
            add("block_not_object", `${field} MUST be a JSON object when present`, 1);
    for (const field of ["domain", "provenance"])
        if (field in top && typeof top[field] !== "string")
            add(`${field}_not_string`, `${field} MUST be a string when present (§-02)`, 1);
    if ("constraints" in top && !Array.isArray(top.constraints))
        add("constraints_not_array", "constraints MUST be an array when present (§8.1)", 1);
    for (const path of pathFind(top, "float", MAX_PATH_FINDINGS, MAX_PATH_CHARS))
        add("float_in_digest_field", `floating-point value at ${path}; §5.1 forbids it`, 1);
    for (const path of pathFind(top, "unsafe", MAX_PATH_FINDINGS, MAX_PATH_CHARS))
        add("unsafe_integer_in_digest_field", `integer outside the JS-safe range (+/-9007199254740991) at ${path}`, 1);
    const disposition = object(top.disposition);
    if (disposition !== undefined) {
        if (disposition.approver === undefined || disposition.approver === null)
            add("missing_required_field", "disposition.approver is REQUIRED (§5.4)", 1);
        else if (typeof disposition.approver !== "string")
            add("field_not_string", "disposition.approver MUST be a string (§5.4)", 1);
        else if (!["human", "policy", "counterparty"].includes(disposition.approver))
            add("approver_invalid", "disposition.approver has an invalid value (§5.4)", 1);
        if (!("decision" in disposition))
            add("missing_required_field", "disposition.decision is REQUIRED (§5.4)", 1);
        if (typeof disposition.human_disposed !== "boolean")
            add("field_not_bool", "disposition.human_disposed MUST be boolean (§5.4)", 1);
        if (disposition.human_disposed === true && disposition.approver !== "human")
            add("dishonest_human_disposed", "human_disposed=true with non-human approver (§5.4)", undefined, "warning");
    }
    // A string-typed member holding any other JSON type (a number, a boolean,
    // null, a list, an object) fails check 1 ("REQUIRED fields present and
    // typed", §6). The never-reject rule for unregistered values (§4, §12)
    // covers well-typed strings only: a list where a string belongs is a type
    // error, not an unknown value.
    if (Object.hasOwn(top, "epoch_id") && typeof top.epoch_id !== "string")
        add("field_not_string", "epoch_id MUST be a string when present (§5.1)", 1);
    if (Object.hasOwn(top, "decision_id") && typeof top.decision_id !== "string")
        add("field_not_string", "decision_id MUST be a string when present (§5.1)", 1);
    for (const [block, member] of STRING_MEMBERS) {
        const members = object(top[block]);
        if (members !== undefined &&
            Object.hasOwn(members, member) &&
            typeof members[member] !== "string")
            add("field_not_string", `${block}.${member} MUST be a string when present (§6 check 1)`, 1);
    }
    const chain = object(top.chain);
    if (chain !== undefined) {
        if (!(typeof chain.parent_capsule_id === "string" &&
            isHex64(chain.parent_capsule_id)))
            add("chain_parent_malformed", "chain.parent_capsule_id MUST be 64-hex capsule_id (§5.4.4)", 1);
        if (!("relation" in chain))
            add("missing_required_field", "chain.relation is REQUIRED when chain block is present (§5.4.4)", 1);
    }
    findings.push(...references.filter((finding) => finding.check === 1));
    let recomputed;
    const identityProfileValid = top.format_version === "4" &&
        top.canonicalization_id === "jcs" &&
        !declaresDigestAlg;
    // Only a format, canonicalization or digest algorithm declaration stops the
    // computation (§6 check 1); a malformed capsule_id does not. An absent
    // capsuleId in the result already records that no computation was attempted,
    // so do not add a derived capsule_id_uncomputable finding for the same cause.
    if (identityProfileValid) {
        try {
            recomputed = await computeCapsuleId(top);
            if (Object.hasOwn(top, "capsule_id") && recomputed !== top.capsule_id)
                add("capsule_id_mismatch", `recomputed ${recomputed} != carried ${typeof top.capsule_id === "string" ? top.capsule_id : JSON.stringify(top.capsule_id)}`, 2);
        }
        catch (error) {
            if (error instanceof ComputationFailedError)
                computations.record(error);
            // Check 1 has named a float or an unsafe integer already.
            else if (!findings.some(({ code }) => (error instanceof JcsFloatError &&
                code === "float_in_digest_field") ||
                (error instanceof JcsUnsafeIntegerError &&
                    code === "unsafe_integer_in_digest_field")))
                add("capsule_id_uncomputable", String(error), 2);
        }
    }
    const effect = object(top.effect);
    const status = typeof effect?.status === "string" ? effect.status : "";
    if (status === "confirmed" &&
        !(typeof effect?.response_digest === "string" &&
            isHex64(effect.response_digest)))
        add("confirmed_without_response", "effect.status 'confirmed' requires 64-hex response_digest (§5.2)", 3);
    const effectMode = effect === undefined || status === "planned"
        ? "not_applicable"
        : status === "confirmed" &&
            typeof effect.response_digest === "string" &&
            isHex64(effect.response_digest)
            ? "confirmed"
            : "dispatched_unconfirmed";
    const verdict = typeof disposition?.verdict_class === "string"
        ? disposition.verdict_class
        : "";
    if (new Set([
        "blocked",
        "hitl_dispatched",
        "denied",
        "engine_failure",
        "deferred",
        "needs_decision",
        "expired",
        "escalated",
        "resolved",
    ]).has(verdict) &&
        effectMode !== "not_applicable")
        add("verdict_effect_conflict", `verdict_class ${JSON.stringify(verdict)} requires effect_mode "not_applicable" (§5.4.2)`, 4);
    // An errored Capsule that carries no `effect` member at all does not say what
    // happened. That is reported, not refused, and never read as "nothing
    // happened": the derived effect_mode is not "not_applicable".
    const erroredWithoutEffect = verdict === "errored" && !Object.hasOwn(top, "effect");
    if (erroredWithoutEffect)
        add("errored_effect_unknown", "verdict_class 'errored' without an effect: whether the effect happened is not known, and it may have happened in part (§5.4.2)", 4, "info");
    else if (verdict === "errored" && effectMode !== "dispatched_unconfirmed")
        add("verdict_effect_conflict", `verdict_class "errored" requires effect_mode "dispatched_unconfirmed", but derived effect_mode is ${JSON.stringify(effectMode)} (§5.4.2)`, 4);
    if (effectMode === "not_applicable" &&
        effect?.effect_attestation !== undefined &&
        effect.effect_attestation !== null)
        add("effect_attestation_present", "effect_attestation MUST be absent for effect_mode 'not_applicable' (§5.2)", 5);
    if (effect !== undefined &&
        status !== "planned" &&
        (effect.effect_attestation === undefined ||
            effect.effect_attestation === null))
        add("effect_attestation_missing", "dispatched effect requires effect_attestation (§5.2)", 5);
    if (chain !== undefined) {
        // Check 6: the parent must be located in the store and, when the store
        // holds it as an object, validate: its capsule_id recomputes from its
        // content (§5.4.4), else chain_parent_invalid. The parent's other findings
        // are its own result's. A bare id string in the store is accepted as
        // asserted by the caller.
        const parentId = chain.parent_capsule_id;
        // A parent or anchor whose digest failed gives no check-6 finding.
        await computations.attempt(async () => {
            if (index === undefined)
                add("chain_check_store_level", "chain parent-existence and concurrent-supersedes are store-level checks (§6); not run without store", 6, "info");
            else if (typeof parentId === "string") {
                const error = await index.parentError(parentId);
                if (error === "chain_parent_missing")
                    add(error, `chain parent ${parentId} not found in store (§6)`, 6);
                else if (error === "chain_parent_invalid")
                    add(error, `chain parent ${parentId} is in the store but its content does not match that capsule_id (§6)`, 6);
                else if (chain.relation === "supersedes") {
                    const parent = await index.capsule(parentId);
                    if (parent === undefined)
                        add("deferral_binding_not_evaluated", `chain parent ${parentId} is in the store only as an identifier or does not recompute; the deferral binding rule was not evaluated (§5.4.4)`, 6, "info");
                    else
                        findings.push(...(await deferralBindingFindings(top, parent, index)));
                }
            }
        });
    }
    findings.push(...references.filter((finding) => finding.check === 6));
    const crossParty = object(top.cross_party);
    let crossPartyRung;
    if (crossParty !== undefined)
        crossPartyRung =
            typeof crossParty.counterparty_ref === "string" &&
                isHex64(crossParty.counterparty_ref) &&
                typeof crossParty.correlator === "string" &&
                crossParty.correlator !== ""
                ? crossParty.substantive === true
                    ? "full_bilateral"
                    : "acknowledged_receipt"
                : "unilateral_fallback";
    const derivedEffectMode = erroredWithoutEffect
        ? "dispatched_unconfirmed"
        : effectMode;
    const assurance = {
        effect_mode: derivedEffectMode,
        attestation_mode: "self_attested",
        ledger_mode: chain === undefined ? "standalone" : "chained",
        ...(crossPartyRung === undefined
            ? {}
            : { cross_party_rung: crossPartyRung }),
    };
    const stated = object(top.assurance);
    const rank = {
        not_applicable: 0,
        dispatched_unconfirmed: 0,
        confirmed: 1,
    };
    if (typeof stated?.effect_mode === "string" &&
        (rank[stated.effect_mode] ?? -1) > rank[derivedEffectMode])
        add("assurance_overclaim", `claimed effect_mode ${JSON.stringify(stated.effect_mode)} but verifier derived ${JSON.stringify(derivedEffectMode)} (§5.3)`, 7);
    const attestationRank = {
        self_attested: 0,
        anchored: 1,
    };
    if (typeof stated?.attestation_mode === "string" &&
        (attestationRank[stated.attestation_mode] ?? -1) >
            attestationRank.self_attested)
        add("assurance_overclaim", `claimed attestation_mode ${JSON.stringify(stated.attestation_mode)} but verifier derived "self_attested" (§5.3)`, 7, "info");
    const ledgerRank = {
        standalone: 0,
        chained: 1,
        anchored: 2,
    };
    const ledgerMode = chain === undefined ? "standalone" : "chained";
    if (typeof stated?.ledger_mode === "string" &&
        (ledgerRank[stated.ledger_mode] ?? -1) > ledgerRank[ledgerMode])
        add("assurance_overclaim", `claimed ledger_mode ${JSON.stringify(stated.ledger_mode)} but verifier derived ${JSON.stringify(ledgerMode)} (§5.3)`, 7, "info");
    const crossRank = {
        unilateral_fallback: 0,
        acknowledged_receipt: 1,
        full_bilateral: 2,
    };
    if (typeof stated?.cross_party_rung === "string" &&
        (crossRank[stated.cross_party_rung] ?? -1) >
            crossRank[crossPartyRung ?? "unilateral_fallback"])
        add("assurance_overclaim", `claimed cross_party_rung ${JSON.stringify(stated.cross_party_rung)} but verifier derived ${JSON.stringify(crossPartyRung ?? "unilateral_fallback")} (§5.3 Cross-party assurance)`, 7, "info");
    const fields = [
        ["verdict_class", disposition, "verdict_class"],
        ["disposition.decision", disposition, "decision"],
        ["effect.type", effect, "type"],
        ["irreversibility_class", effect, "irreversibility_class"],
        ["effect_attestation", effect, "effect_attestation"],
        ["chain.relation", chain, "relation"],
    ];
    for (const [registry, block, member] of fields) {
        const value = block?.[member];
        const accepted = new Set([
            ...(known[registry] ?? []),
            ...(extensions[registry] ?? []),
        ]);
        if (typeof value === "string" && !accepted.has(value)) {
            add("unknown_registry_value", `${member}=${JSON.stringify(value)} is not a seeded ${registry} value; informational, not rejected (§12)`, 8, "info");
            if (registry === "effect_attestation")
                add("effect_attestation_graded_floor", "unknown effect_attestation is graded no stronger than 'runtime_claimed' (§5.2)", 8, "info");
        }
    }
    findings.push(...references.filter((finding) => finding.check === 8));
    provenanceModeFindings(top, add, assurance);
    // domain and provenance: a string outside the seeded registry is
    // informational, never a rejection (REGISTRY §8, §9); any other type is
    // reported above. No numbered check covers them.
    for (const [field, seeded, section] of [
        ["domain", domainValues, 8],
        ["provenance", provenanceValues, 9],
    ]) {
        const value = top[field];
        if (typeof value === "string" &&
            !seeded.has(value) &&
            !value.startsWith("x-"))
            add(`${field}_unknown_value`, `${field}=${JSON.stringify(value)} is not a seeded value; informational, not rejected (§-02 REGISTRY §${section})`, undefined, "info");
    }
    const failure = computations.failure;
    return {
        result: {
            // Never ok with a check that did not run, or without the Capsule ID.
            ok: failure === undefined &&
                recomputed !== undefined &&
                !findings.some((finding) => finding.severity === "error"),
            findings,
            assurance,
            ...(recomputed === undefined ? {} : { capsuleId: recomputed }),
            ...(retention.length === 0 ? {} : { declaredRetention: retention }),
        },
        ...(failure === undefined ? {} : { failure }),
    };
}
const PROVENANCE_BACKFILLED_FIELDS = [
    "source_ref",
    "source_asserted_at",
    "import_batch",
    "imported_at",
];
/**
 * Whether `value` is an RFC 3339 date-time: a calendar date in years 0000 to
 * 9999, any offset or fraction, second 60 only where a leap second can be: the
 * last minute of a month in UTC (RFC 3339 section 5.7).
 */
function isRfc3339(value) {
    const m = /^(\d{4})-(\d\d)-(\d\d)[Tt](\d\d):(\d\d):(\d\d)(?:\.\d+)?(?:[Zz]|([+-]\d\d):(\d\d))$/u.exec(value);
    if (m === null)
        return false;
    const [year, month, day, hour, minute, second, offsetHour, offsetMinute] = m
        .slice(1)
        .map((part) => Number(part ?? 0));
    // Day 0 of the next month is the last of this one; setUTCFullYear takes a
    // year below 100 as written.
    const last = new Date(0);
    last.setUTCFullYear(year, month, 0);
    const lastDay = last.getUTCDate();
    if (month < 1 ||
        month > 12 ||
        day < 1 ||
        day > lastDay ||
        hour > 23 ||
        minute > 59 ||
        second > 60 ||
        Math.abs(offsetHour) > 23 ||
        offsetMinute > 59)
        return false;
    if (second < 60)
        return true;
    const offset = 60 * Math.abs(offsetHour) + offsetMinute;
    const utcMinute = 60 * hour + minute + (m[7]?.startsWith("-") ? offset : -offset);
    return ((utcMinute === 1439 && day === lastDay) ||
        // 23:59 UTC on the day before.
        (utcMinute === -1 && day === 1));
}
/**
 * Whether `value` is an RFC 3339 date-time whose offset may be absent: a source
 * that states no time zone is carried as given, and none is assumed. Second 60
 * is then allowed at any minute, as its UTC minute is not known.
 */
function isSourceTime(value) {
    const second = value.slice(17, 19).replace("60", "59");
    return (isRfc3339(value) ||
        isRfc3339(`${value.slice(0, 17)}${second}${value.slice(19)}Z`));
}
const nonEmptyString = (value) => typeof value === "string" && value !== "";
const shown = (value) => value instanceof JsonNumber ? value.raw : JSON.stringify(value ?? null);
/**
 * Check 9: provenance mode (§5.3(bis)), ported from the Go and Python
 * verifiers. A backfilled record's occurrence-time claim is capped at
 * self-attested unless a `references[]` entry cites
 * `corroborates_source_time` with a digest of the form its `digest_alg`, one
 * the profile defines, gives it; a time-rung overclaim and the
 * `imported_at == source_asserted_at` laundering shape gate `ok`.
 */
function provenanceModeFindings(top, add, assurance) {
    const pm = object(top.provenance_mode);
    if (pm === undefined)
        return;
    const mode = pm.mode;
    if (mode === "backfilled" || mode === "contemporaneous")
        assurance.provenance_mode = mode;
    else
        add("provenance_mode_invalid", `provenance_mode.mode MUST be one of backfilled|contemporaneous (§5.3(bis) Provenance mode); got ${shown(mode)}`, 9);
    if (mode === "backfilled") {
        for (const field of PROVENANCE_BACKFILLED_FIELDS) {
            const value = pm[field];
            if (value === undefined || value === null || value === "")
                add("provenance_mode_missing_required_field", `provenance_mode.${field} is REQUIRED when mode='backfilled' (§5.3(bis) Provenance mode)`, 9);
        }
        if (Object.hasOwn(pm, "source_ref")) {
            const sourceRef = object(pm.source_ref);
            if (sourceRef === undefined)
                add("provenance_mode_source_ref_malformed", "provenance_mode.source_ref MUST be a JSON object when present (§5.3(bis) Provenance mode)", 9);
            else {
                for (const field of ["type", "digest_alg", "digest"])
                    if (!nonEmptyString(sourceRef[field]))
                        add("provenance_mode_source_ref_malformed", `provenance_mode.source_ref.${field} MUST be a non-empty string (§5.3(bis) Provenance mode)`, 9);
                const formError = digestFormError(sourceRef);
                if (formError !== undefined)
                    add("provenance_mode_source_ref_malformed", `provenance_mode.source_ref.${formError} (§5.3(bis) Provenance mode)`, 9);
            }
        }
        for (const field of ["source_asserted_at", "imported_at"]) {
            const value = pm[field];
            const valid = field === "source_asserted_at" ? isSourceTime : isRfc3339;
            if (typeof value === "string" && value !== "" && !valid(value))
                add("provenance_mode_time_malformed", `provenance_mode.${field} MUST be an RFC 3339 date-time (§5.3(bis) Provenance mode)`, 9);
        }
        if (typeof pm.imported_at === "string" &&
            typeof pm.source_asserted_at === "string" &&
            pm.imported_at === pm.source_asserted_at)
            add("provenance_time_laundering_shape", "provenance_mode.imported_at equals source_asserted_at on a backfilled record; this is the shape a laundering producer would construct to make an import look contemporaneous (§5.3(bis) Provenance mode)", 9);
        let timeRung;
        const rawRung = pm.time_rung;
        if (rawRung === "self_attested" || rawRung === "witnessed")
            timeRung = rawRung;
        else if (rawRung !== undefined && rawRung !== null)
            add("provenance_mode_invalid", `provenance_mode.time_rung MUST be one of self_attested|witnessed (§5.3(bis) Provenance mode); got ${shown(rawRung)}`, 9);
        const references = Array.isArray(top.references) ? top.references : [];
        const corroborated = references.some((raw) => {
            const reference = object(raw);
            return (reference !== undefined &&
                reference.citation_purpose === "corroborates_source_time" &&
                nonEmptyString(reference.type) &&
                isReferenceDigest(reference.digest, reference.digest_alg));
        });
        if (timeRung === "witnessed" && !corroborated)
            add("provenance_time_rung_overclaim", "provenance_mode.time_rung='witnessed' claimed without a well-formed references[] entry citing citation_purpose='corroborates_source_time' (§5.3(bis) Provenance mode)", 9);
        assurance.provenance_time_rung = corroborated
            ? "witnessed"
            : "self_attested";
    }
    else if (mode === "contemporaneous") {
        const orphaned = [...PROVENANCE_BACKFILLED_FIELDS, "time_rung"].filter((field) => pm[field] !== undefined && pm[field] !== null);
        if (orphaned.length)
            add("provenance_mode_invalid", `provenance_mode fields [${orphaned.join(" ")}] are meaningful only when mode='backfilled' (§5.3(bis) Provenance mode)`, 9);
    }
}
export async function verifyStore(capsules, extensions = {}) {
    // The Capsules themselves are the store, indexed once so each parent is
    // validated once.
    const index = new StoreIndex(capsules);
    const results = (await Promise.all(capsules.map((capsule) => class1(capsule, index, extensions)))).map(settled);
    // A supersedes that violates the deferral binding rule, or names a parent
    // that does not recompute, does not close its parent, so it is not a
    // candidate for the earliest authoritative one.
    const seen = new Set();
    capsules.forEach((capsule, position) => {
        const chain = object(object(capsule)?.chain);
        if (chain?.relation !== "supersedes" ||
            typeof chain.parent_capsule_id !== "string" ||
            results[position].findings.some((f) => DEFERRAL_BINDING_CODES.has(f.code) ||
                f.code === "chain_parent_invalid"))
            return;
        if (seen.has(chain.parent_capsule_id)) {
            const finding = {
                code: "concurrent_supersedes",
                detail: `later supersedes for parent ${chain.parent_capsule_id} is non-authoritative`,
                severity: "info",
                check: 6,
            };
            results[position] = {
                ...results[position],
                findings: [...results[position].findings, finding],
            };
        }
        seen.add(chain.parent_capsule_id);
    });
    return results;
}
//# sourceMappingURL=verify.js.map