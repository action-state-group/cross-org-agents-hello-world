const encoder = new TextEncoder();
export const CONTENT_TYPE = "application/agent-action-capsule-id";
export const hex64 = /^[0-9a-f]{64}$/u;
export function concat(...parts) {
    const result = new Uint8Array(parts.reduce((length, part) => length + part.length, 0));
    let offset = 0;
    for (const part of parts) {
        result.set(part, offset);
        offset += part.length;
    }
    return result;
}
export function hexToBytes(value) {
    const result = new Uint8Array(value.length / 2);
    for (let i = 0; i < result.length; i += 1)
        result[i] = Number.parseInt(value.slice(i * 2, i * 2 + 2), 16);
    return result;
}
export function equalBytes(left, right) {
    return (left.length === right.length &&
        left.every((byte, index) => byte === right[index]));
}
function head(major, length) {
    if (length < 24)
        return Uint8Array.of((major << 5) | length);
    if (length < 256)
        return Uint8Array.of((major << 5) | 24, length);
    if (length < 65536)
        return Uint8Array.of((major << 5) | 25, length >>> 8, length & 255);
    if (length <= 0xffffffff)
        return Uint8Array.of((major << 5) | 26, length >>> 24, (length >>> 16) & 255, (length >>> 8) & 255, length & 255);
    throw new RangeError("CBOR value too large");
}
function bstr(value) {
    return concat(head(2, value.length), value);
}
function tstr(value) {
    const bytes = encoder.encode(value);
    return concat(head(3, bytes.length), bytes);
}
function array(parts) {
    return concat(head(4, parts.length), ...parts);
}
export function producerProtectedHeaders(publicKey) {
    return protectedHeadersFor(CONTENT_TYPE, publicKey);
}
/** Protected header bytes for a COSE_Sign1 over an arbitrary content type. */
export function protectedHeadersFor(contentType, publicKey) {
    return concat(Uint8Array.of(0xa3, 0x03), tstr(contentType), Uint8Array.of(0x04), bstr(publicKey), Uint8Array.of(0x01, 0x27));
}
/** Bytes covered by the Producer Envelope Ed25519 signature. */
export function producerEnvelopeSigningBytes(protectedBytes, payload) {
    return array([
        tstr("Signature1"),
        bstr(protectedBytes),
        bstr(new Uint8Array()),
        bstr(payload),
    ]);
}
export function encodeProducerEnvelope(protectedBytes, payload, signature) {
    return concat(Uint8Array.of(0xd2), array([
        bstr(protectedBytes),
        Uint8Array.of(0xa0),
        bstr(payload),
        bstr(signature),
    ]));
}
const spkiPrefix = hexToBytes("302a300506032b6570032100");
export function producerPublicKeySpki(publicKey) {
    return concat(spkiPrefix, publicKey);
}
//# sourceMappingURL=producer-envelope-wire.js.map