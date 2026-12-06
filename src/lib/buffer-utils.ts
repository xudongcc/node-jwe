import { randomFillSync } from "node:crypto";

/** Shared lenient UTF-8 `TextDecoder`. */
export const decoder: TextDecoder = new TextDecoder();

/** Strict fatal UTF-8 `TextDecoder` rejecting ill-formed byte sequences in JOSE headers. */
export const strictDecoder: TextDecoder = new TextDecoder("utf-8", {
  fatal: true,
});

const INVALID_BASE64_MESSAGE =
  "The input to be decoded is not correctly encoded.";
const UNPADDED_BASE64URL_RE = /^[A-Za-z0-9\-_]*$/;
const PADDED_BASE64URL_RE = /^[A-Za-z0-9\-_]*={0,2}$/;
const ASCII_WHITESPACE_RE = /[\t\n\f\r ]+/g;
const MAX_UINT32 = 2 ** 32;
const POOL_SIZE = 4096;

const pool = new Uint8Array(POOL_SIZE);
let poolOffset = POOL_SIZE;

/**
 * Encodes an ASCII-only string into a `Uint8Array`, throwing `TypeError` if any non-ASCII code unit is encountered.
 * @param input - ASCII string to encode.
 * @returns Encoded ASCII byte array.
 */
export function encodeAscii(input: string): Uint8Array {
  const bytes = new Uint8Array(input.length);
  for (let i = 0; i < input.length; i++) {
    const code = input.charCodeAt(i);
    if (code > 127) {
      throw new TypeError("non-ASCII string encountered in encode()");
    }
    bytes[i] = code;
  }
  return bytes;
}

/**
 * Encodes a UTF-8 string or `Uint8Array` into unpadded Base64URL.
 * @param input - UTF-8 string or raw bytes.
 * @returns Unpadded Base64URL string.
 */
export function encodeBase64url(input: Uint8Array | string): string {
  if (typeof input === "string") {
    return Buffer.from(input, "utf8").toString("base64url");
  }
  return Buffer.from(input.buffer, input.byteOffset, input.byteLength).toString(
    "base64url",
  );
}

/**
 * Strictly decodes a Base64URL string into a `Uint8Array`.
 * Rejects `+`, `/`, malformed padding, and non-Base64URL characters.
 * @param input - Base64URL string.
 * @returns Decoded byte array.
 */
export function decodeBase64url(input: string): Uint8Array {
  let cleaned = input;
  if (cleaned.length % 4 === 1 || !UNPADDED_BASE64URL_RE.test(cleaned)) {
    cleaned = cleaned.replace(ASCII_WHITESPACE_RE, "");
    if (
      cleaned.length % 4 === 1 ||
      !PADDED_BASE64URL_RE.test(cleaned) ||
      (cleaned.includes("=") && cleaned.length % 4 !== 0)
    ) {
      throw new TypeError(INVALID_BASE64_MESSAGE);
    }
  }
  const buf = Buffer.from(cleaned, "base64url");
  return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
}

/**
 * Encodes the bit length of `byteLength` as an 8-byte unsigned big-endian integer (`AL`).
 * @param byteLength - Byte length of the Additional Authenticated Data.
 * @returns 8-byte big-endian bit-length buffer.
 */
export function uint64beBits(byteLength: number): Uint8Array {
  const bitLength = byteLength * 8;
  const high = Math.floor(bitLength / MAX_UINT32);
  const low = bitLength >>> 0;
  return new Uint8Array([
    (high >>> 24) & 0xff,
    (high >>> 16) & 0xff,
    (high >>> 8) & 0xff,
    high & 0xff,
    (low >>> 24) & 0xff,
    (low >>> 16) & 0xff,
    (low >>> 8) & 0xff,
    low & 0xff,
  ]);
}

/**
 * Generates `byteLength` cryptographically strong random bytes, amortizing
 * OpenSSL `RAND_bytes` boundary crossings via a zero-on-read `Uint8Array` pool.
 * @param byteLength - Number of random bytes to generate.
 * @returns Fresh `Uint8Array` populated with CSPRNG bytes.
 */
export function randomBytesSync(byteLength: number): Uint8Array {
  if (byteLength > POOL_SIZE) {
    return randomFillSync(new Uint8Array(byteLength));
  }
  if (poolOffset + byteLength > POOL_SIZE) {
    randomFillSync(pool);
    poolOffset = 0;
  }
  const out = pool.slice(poolOffset, poolOffset + byteLength);
  pool.fill(0, poolOffset, poolOffset + byteLength);
  poolOffset += byteLength;
  return out;
}
