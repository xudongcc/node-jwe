import {
  decodeBase64url,
  decoder,
  encodeBase64url,
} from "../lib/buffer-utils.js";

const INVALID_BASE64_MESSAGE =
  "The input to be decoded is not correctly encoded.";

/**
 * Encodes bytes or a UTF-8 string into unpadded Base64URL.
 * @param input - Bytes or UTF-8 string to encode.
 * @returns Unpadded Base64URL representation of `input`.
 */
export function encode(input: Uint8Array | string): string {
  if (typeof input !== "string" && !(input instanceof Uint8Array)) {
    throw new TypeError("input must be a string or an instance of Uint8Array");
  }
  return encodeBase64url(input);
}

/**
 * Decodes Base64URL text or its UTF-8 byte representation into a `Uint8Array`.
 * Standard Base64 `+` and `/` characters are rejected with `TypeError`.
 * @param input - Base64URL string or its UTF-8 bytes.
 * @returns Decoded byte array.
 */
export function decode(input: Uint8Array | string): Uint8Array {
  if (typeof input === "string") {
    return decodeBase64url(input);
  }
  if (input instanceof Uint8Array) {
    return decodeBase64url(decoder.decode(input));
  }
  throw new TypeError(INVALID_BASE64_MESSAGE);
}
