import type {
  CompactJWEHeaderParameters,
  EncryptOptions,
  JWEHeaderParameters,
  JWEKeyManagementHeaderParameters,
  KeyInput,
} from "../types.js";
import { JWEInvalid } from "../util/errors.js";
import { encodeBase64url } from "./buffer-utils.js";
import {
  encryptContentAsync,
  encryptContentSync,
} from "./content-encryption.js";
import { compressPlaintext } from "./deflate.js";
import {
  isCekTransport,
  type JweAlgorithmDescriptor,
  type JweEncryptionDescriptor,
  resolveJweAlgorithm,
  resolveJweEncryption,
} from "./jwe-algorithms.js";
import {
  isNonExtractableCryptoKey,
  prepareKey,
  prepareKeySync,
} from "./key.js";
import {
  encryptKeyManagementAsync,
  encryptKeyManagementSync,
} from "./key-management.js";
import {
  assertUint8Array,
  isPlainObject,
  validateJweHeaders,
} from "./validate.js";

/**
 * Builder state passed from `CompactEncrypt` into the JWE encryption pipeline.
 */
export interface CompactEncryptInput {
  plaintext: Uint8Array;
  protectedHeader: CompactJWEHeaderParameters | undefined;
  cek: Uint8Array | undefined;
  iv: Uint8Array | undefined;
  keyManagementParameters: JWEKeyManagementHeaderParameters | undefined;
}

/**
 * Joins the five encoded Compact JWE segments with period delimiters.
 * @param protectedEncoded - Base64URL-encoded JWE Protected Header.
 * @param encryptedKey - Raw JWE Encrypted Key bytes when present.
 * @param iv - Raw JWE Initialization Vector bytes.
 * @param ciphertext - Raw JWE Ciphertext bytes.
 * @param tag - Raw JWE Authentication Tag bytes.
 * @returns Five-part Compact JWE string.
 */
function serializeCompactJwe(
  protectedEncoded: string,
  encryptedKey: Uint8Array | undefined,
  iv: Uint8Array,
  ciphertext: Uint8Array,
  tag: Uint8Array,
): string {
  return [
    protectedEncoded,
    encryptedKey ? encodeBase64url(encryptedKey) : "",
    encodeBase64url(iv),
    encodeBase64url(ciphertext),
    encodeBase64url(tag),
  ].join(".");
}

/**
 * Validates encryption input state, JOSE headers, and algorithm descriptors prior to encryption.
 * @param input - Collected encryption builder inputs.
 * @param options - Optional JWE encryption options.
 * @returns Normalized header, pre-serialized header JSON, and algorithm descriptors.
 */
function prepareEncrypt(
  input: CompactEncryptInput,
  options?: EncryptOptions,
): {
  header: CompactJWEHeaderParameters;
  serializedHeader: string;
  algEntry: JweAlgorithmDescriptor;
  encEntry: JweEncryptionDescriptor;
} {
  if (!input.protectedHeader) {
    throw new JWEInvalid(
      "either setProtectedHeader, setUnprotectedHeader, or sharedUnprotectedHeader must be called before #encrypt()",
    );
  }
  const crit = options !== undefined ? options.crit : undefined;

  if (input.cek !== undefined) {
    assertUint8Array(input.cek, "JWE Content Encryption Key");
  }
  if (input.iv !== undefined) {
    assertUint8Array(input.iv, "JWE Initialization Vector");
  }
  if (
    input.keyManagementParameters !== undefined &&
    !isPlainObject(input.keyManagementParameters)
  ) {
    throw new TypeError("JWE Key Management Parameters must be an object");
  }

  const { header, serializedHeader, alg, enc } = validateJweHeaders(
    input.protectedHeader,
    crit,
    true,
  );
  const encEntry = resolveJweEncryption(enc);
  const algEntry = resolveJweAlgorithm(alg);
  if (input.cek !== undefined && !isCekTransport(algEntry)) {
    throw new TypeError(
      `setContentEncryptionKey cannot be called with JWE "alg" (Algorithm) Header ${alg}`,
    );
  }
  return {
    header,
    serializedHeader,
    algEntry,
    encEntry,
  };
}

/**
 * Encodes the final JWE Protected Header, AAD bytes, and optional DEFLATE-compressed payload.
 * @param plaintext - Raw plaintext bytes.
 * @param header - Normalized JWE Protected Header.
 * @param serializedHeader - Pre-serialized JSON for `header` when no key management parameters are added.
 * @param parameters - Additional key management header parameters when produced.
 * @returns Encoded protected header, AAD bytes, and payload ready for AEAD encryption.
 */
function prepareContentInput(
  plaintext: Uint8Array,
  header: CompactJWEHeaderParameters,
  serializedHeader: string,
  parameters: JWEHeaderParameters | undefined,
): {
  protectedEncoded: string;
  aad: Uint8Array;
  payload: Uint8Array;
} {
  const headerJson = parameters
    ? JSON.stringify({ ...header, ...parameters })
    : serializedHeader;
  const protectedEncoded = encodeBase64url(headerJson);
  const aad = Buffer.from(protectedEncoded, "ascii");
  const payload =
    header.zip === "DEF" ? compressPlaintext(plaintext) : plaintext;
  return { protectedEncoded, aad, payload };
}

/**
 * Synchronously executes key management, content encryption, and Compact JWE serialization.
 * @param input - Collected encryption builder inputs.
 * @param key - Public key or secret to encrypt the JWE with.
 * @param options - Optional JWE encryption options.
 * @returns Five-part Compact JWE string.
 */
export function encryptCompactSync(
  input: CompactEncryptInput,
  key: KeyInput,
  options?: EncryptOptions,
): string {
  const { header, serializedHeader, algEntry, encEntry } = prepareEncrypt(
    input,
    options,
  );
  const prepared = prepareKeySync(
    algEntry.family === "dir" ? encEntry : algEntry,
    key,
    "encrypt",
  );
  const [cek, encryptedKey, parameters] = encryptKeyManagementSync(
    algEntry,
    encEntry,
    prepared.runtime,
    header,
    input.cek,
    input.keyManagementParameters,
  );
  const { protectedEncoded, aad, payload } = prepareContentInput(
    input.plaintext,
    header,
    serializedHeader,
    parameters,
  );
  const { ciphertext, tag, iv } = encryptContentSync(
    encEntry,
    payload,
    cek,
    input.iv,
    aad,
  );

  return serializeCompactJwe(
    protectedEncoded,
    encryptedKey,
    iv,
    ciphertext,
    tag,
  );
}

/**
 * Asynchronously executes key management, content encryption, and Compact JWE serialization.
 * @param input - Collected encryption builder inputs.
 * @param key - Public key or secret to encrypt the JWE with.
 * @param options - Optional JWE encryption options.
 * @returns Resolved five-part Compact JWE string.
 */
export async function encryptCompact(
  input: CompactEncryptInput,
  key: KeyInput,
  options?: EncryptOptions,
): Promise<string> {
  if (
    !isNonExtractableCryptoKey(key) &&
    !isNonExtractableCryptoKey(input.keyManagementParameters?.epk)
  ) {
    return encryptCompactSync(input, key, options);
  }

  const { header, serializedHeader, algEntry, encEntry } = prepareEncrypt(
    input,
    options,
  );
  const prepared = prepareKey(
    algEntry.family === "dir" ? encEntry : algEntry,
    key,
    "encrypt",
  );
  const [cek, encryptedKey, parameters] = await encryptKeyManagementAsync(
    algEntry,
    encEntry,
    prepared.runtime,
    header,
    input.cek,
    input.keyManagementParameters,
  );
  const { protectedEncoded, aad, payload } = prepareContentInput(
    input.plaintext,
    header,
    serializedHeader,
    parameters,
  );
  const { ciphertext, tag, iv } = await encryptContentAsync(
    encEntry,
    payload,
    cek,
    input.iv,
    aad,
  );

  return serializeCompactJwe(
    protectedEncoded,
    encryptedKey,
    iv,
    ciphertext,
    tag,
  );
}
