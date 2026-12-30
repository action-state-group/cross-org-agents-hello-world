import { asJsonObject as object } from "./json.js";
/**
 * Artifact types this document declares (§5.5.5 Shape): a Capsule, named by its
 * Capsule ID, and a Re-anchor Statement, named by its JCS digest.
 */
const CAPSULE_TYPE = "agent-action-capsule";
const REANCHOR_TYPE = "agent-action-capsule-reanchor";
/**
 * The digest algorithms the profile defines, with the length of a digest in
 * lower-case hex. This package computes SHA-256 only; a `references` entry may
 * name either.
 */
const DIGEST_HEX_LENGTHS = new Map([
    ["SHA-256", 64],
    ["SHA-384", 96],
]);
/**
 * Whether `digest` has the form `digestAlg` gives it, false for an algorithm
 * the profile does not define.
 */
export function isReferenceDigest(digest, digestAlg) {
    return (typeof digest === "string" &&
        digest.length === DIGEST_HEX_LENGTHS.get(digestAlg) &&
        /^[0-9a-f]+$/u.test(digest));
}
/**
 * What a typed digest of an artifact type this document declares lacks: the
 * length its `digest_alg` fixes, in lower-case hex. Undefined for a foreign
 * type, and for a `digest_alg` this document does not define, which names a
 * different target (Digest as identity), not a malformed entry.
 */
export function digestFormError(ref) {
    const length = DIGEST_HEX_LENGTHS.get(ref.digest_alg);
    if ((ref.type !== CAPSULE_TYPE && ref.type !== REANCHOR_TYPE) ||
        length === undefined ||
        typeof ref.digest !== "string" ||
        ref.digest === "" ||
        isReferenceDigest(ref.digest, ref.digest_alg))
        return undefined;
    return `digest MUST be ${length} lowercase hex for ${ref.type}/${String(ref.digest_alg)}`;
}
/** Draft-04 §5.5.5 structural checks. No target or inclusion proof is resolved. */
/** String-typed members of a references[] entry's retention object (§5.5.5). */
const RETENTION_STRING_MEMBERS = [
    "declarant",
    "retained_until",
    "not_retained_after",
];
/**
 * Check-1 findings for a references[] entry's retention (§5.5.5), in order:
 * the object itself, its REQUIRED declarant (absent or null is missing, as for
 * disposition.approver), the type of each member, and at least one bound.
 */
function retentionFindings(raw, path, add) {
    const retention = object(raw);
    if (retention === undefined) {
        add("field_not_object", `${path} MUST be a JSON object when present (§5.5.5)`, 1);
        return;
    }
    for (const field of RETENTION_STRING_MEMBERS) {
        const present = Object.hasOwn(retention, field);
        if (field === "declarant" && (!present || retention[field] === null))
            add("missing_required_field", `${path}.declarant is REQUIRED (§5.5.5)`, 1);
        else if (present && typeof retention[field] !== "string")
            add("field_not_string", `${path}.${field} MUST be a string when present (§5.5.5)`, 1);
    }
    if (!Object.hasOwn(retention, "retained_until") &&
        !Object.hasOwn(retention, "not_retained_after"))
        add("retention_empty", `${path} MUST carry retained_until or not_retained_after (§5.5.5)`, 1);
}
/** `VerificationResult.declaredRetention` of `capsule`. */
export function declaredRetention(capsule) {
    if (capsule.format_version !== "4" || !Array.isArray(capsule.references))
        return [];
    return capsule.references.flatMap((raw, reference) => {
        const retention = object(object(raw)?.retention);
        if (retention === undefined)
            return [];
        let wellFormed = true;
        retentionFindings(retention, "", () => {
            wellFormed = false;
        });
        if (!wellFormed)
            return [];
        const members = RETENTION_STRING_MEMBERS.filter((field) => Object.hasOwn(retention, field)).map((field) => [field, retention[field]]);
        return [{ reference, ...Object.fromEntries(members) }];
    });
}
export function referenceFindings(capsule, purposes) {
    if (capsule.format_version !== "4")
        return [];
    if (!("references" in capsule))
        return [];
    const findings = [];
    const add = (code, detail, check, severity = "error") => {
        findings.push({ code, detail, check, severity });
    };
    if (!Array.isArray(capsule.references)) {
        add("references_malformed", "references MUST be an array (§5.5.5)", 1);
        return findings;
    }
    const parent = object(capsule.chain)?.parent_capsule_id;
    for (const [i, raw] of capsule.references.entries()) {
        const path = `references[${i}]`;
        const ref = object(raw);
        if (ref === undefined) {
            add("reference_malformed", `${path} MUST be an object (§5.5.5)`, 1);
            continue;
        }
        let wellFormed = true;
        for (const field of ["type", "digest_alg", "digest"]) {
            if (typeof ref[field] !== "string" || ref[field] === "") {
                wellFormed = false;
                add("reference_malformed", `${path}.${field} MUST be a non-empty string (§5.5.5)`, 1);
            }
        }
        // CPB digest contexts include artifact type and algorithm. Hex equality
        // alone does not identify the same target across different contexts.
        const declared = ref.type === CAPSULE_TYPE || ref.type === REANCHOR_TYPE;
        const formError = digestFormError(ref);
        if (formError !== undefined)
            add("reference_malformed", `${path}.${formError} (§5.5.5)`, 1);
        if (ref.type === CAPSULE_TYPE && ref.digest_alg === "SHA-256") {
            if (typeof parent === "string" &&
                parent !== "" &&
                ref.digest === parent) {
                add("reference_duplicates_chain_parent", `${path} duplicates chain.parent_capsule_id (§5.5.5)`, 6);
            }
        }
        // This verifier accepts only AAC's own artifact types and never discovers
        // one from a registry snapshot (CPB Cross-Profile Comparability). Only a
        // well-formed reference is Unresolved; a malformed one is check 1's.
        if (wellFormed && !declared) {
            add("reference_type_unresolved", `${path}.type is not agent-action-capsule or agent-action-capsule-reanchor, the artifact types this verifier accepts; Unresolved (cause: context), informational, not rejected (§5.5.5)`, 8, "info");
        }
        if ("citation_purpose" in ref) {
            if (typeof ref.citation_purpose !== "string" ||
                ref.citation_purpose === "") {
                add("reference_malformed", `${path}.citation_purpose MUST be a non-empty string (§5.5.5)`, 1);
            }
            else if (!purposes.has(ref.citation_purpose)) {
                add("unknown_registry_value", `${path}.citation_purpose is not seeded; informational, not rejected (§12)`, 8, "info");
            }
        }
        if (ref.retention !== undefined)
            retentionFindings(ref.retention, `${path}.retention`, add);
        if ("log_coordinates" in ref) {
            const coordinates = object(ref.log_coordinates);
            if (coordinates === undefined) {
                add("reference_log_coordinates_malformed", `${path}.log_coordinates MUST be an object (§5.5.5)`, 1);
                continue;
            }
            for (const field of ["log_id", "leaf_index", "inclusion_proof"]) {
                if (!(field in coordinates) || coordinates[field] === null) {
                    add("reference_log_coordinates_malformed", `${path}.log_coordinates requires ${field} (§5.5.5)`, 1);
                }
            }
        }
    }
    return findings;
}
//# sourceMappingURL=references.js.map