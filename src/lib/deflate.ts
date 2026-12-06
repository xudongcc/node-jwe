import { deflateRawSync, inflateRawSync } from "node:zlib";

import type { JWEHeaderParameters } from "../types.js";
import { JOSENotSupported, JWEInvalid } from "../util/errors.js";

/**
 * Validates the optional JWE `"zip"` (Compression Algorithm) header parameter,
 * requiring `"DEF"` and integrity protection in the JWE Protected Header.
 * @param joseHeader - Merged JOSE header object.
 * @param protectedHeader - JWE Protected Header object when present.
 */
export function validateZip(
  joseHeader: JWEHeaderParameters,
  protectedHeader: JWEHeaderParameters | undefined,
): void {
  if (joseHeader.zip !== undefined && joseHeader.zip !== "DEF") {
    throw new JOSENotSupported(
      'Unsupported JWE "zip" (Compression Algorithm) Header Parameter value.',
    );
  }
  if (joseHeader.zip !== undefined && !protectedHeader?.zip) {
    throw new JWEInvalid(
      'JWE "zip" (Compression Algorithm) Header Parameter MUST be in a protected header.',
    );
  }
}

/**
 * Compresses JWE plaintext using raw DEFLATE (`"zip": "DEF"`).
 * @param plaintext - Uncompressed plaintext bytes.
 * @returns Raw DEFLATE-compressed bytes.
 */
export function compressPlaintext(plaintext: Uint8Array): Uint8Array {
  try {
    return deflateRawSync(plaintext);
  } catch (cause) {
    throw new JWEInvalid("Failed to compress plaintext", { cause });
  }
}

/**
 * Decompresses raw DEFLATE JWE plaintext with decompression-bomb protection.
 * @param compressed - Compressed plaintext bytes.
 * @param maxDecompressedLength - Validated maximum allowed decompressed byte length (defaults to `250000`).
 * @returns Decompressed plaintext bytes.
 */
export function decompressPlaintext(
  compressed: Uint8Array,
  maxDecompressedLength?: number,
): Uint8Array {
  const limit = maxDecompressedLength ?? 250_000;
  if (limit === 0) {
    throw new JOSENotSupported(
      'JWE "zip" (Compression Algorithm) Header Parameter is not supported.',
    );
  }
  try {
    const output =
      limit === Infinity
        ? inflateRawSync(compressed)
        : inflateRawSync(compressed, { maxOutputLength: limit });
    return new Uint8Array(output);
  } catch (cause) {
    if (
      typeof cause === "object" &&
      cause !== null &&
      "code" in cause &&
      cause.code === "ERR_BUFFER_TOO_LARGE"
    ) {
      throw new JWEInvalid(
        "Decompressed plaintext exceeded the configured limit",
      );
    }
    throw new JWEInvalid("Failed to decompress plaintext", { cause });
  }
}
