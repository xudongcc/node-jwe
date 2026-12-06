import type {
  EncryptOptions,
  FlattenedJWE,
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
import { compressPlaintext, validateZip } from "./deflate.js";
import {
  isCekTransport,
  type JweAlgorithmDescriptor,
  type JweEncryptionDescriptor,
  resolveJweEncryption,
  tryResolveJweAlgorithm,
  unsupportedJweAlgorithm,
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
  isDisjoint,
  isPlainObject,
  serializeJoseHeader,
  validateCrit,
  validateCritDuplicates,
} from "./validate.js";

/**
 * Collected builder state passed into the JWE encryption pipeline across Compact, Flattened, and General JWE.
 */
export interface EncryptInput {
  plaintext: Uint8Array;
  protectedHeader?: JWEHeaderParameters;
  unprotectedHeader?: JWEHeaderParameters;
  sharedUnprotectedHeader?: JWEHeaderParameters;
  aad?: Uint8Array;
  cek?: Uint8Array;
  iv?: Uint8Array;
  keyManagementParameters?: JWEKeyManagementHeaderParameters;
  crit?: Record<string, boolean>;
  /** Place generated key management parameters into the Per-Recipient Unprotected Header (`GeneralEncrypt` with >1 recipient). */
  unprotectedParameters?: boolean;
}

/**
 * Normalized JOSE headers and resolved descriptors produced by `checkEncryptHeaders`.
 */
export interface CheckedEncryptHeaders {
  joseHeader: JWEHeaderParameters & { alg: string; enc: string };
  serializedProtectedHeader?: string;
  encEntry: JweEncryptionDescriptor;
  algEntry: JweAlgorithmDescriptor | undefined;
}

/**
 * Enforces RFC 7516 Section 7.2.1 requirement that header parameter names be disjoint across header tiers.
 * @param protectedHeader - JWE Protected Header when present.
 * @param unprotectedHeader - JWE Per-Recipient Unprotected Header when present.
 * @param sharedUnprotectedHeader - JWE Shared Unprotected Header when present.
 */
export function checkDisjoint(
  protectedHeader: JWEHeaderParameters | undefined,
  unprotectedHeader: JWEHeaderParameters | undefined,
  sharedUnprotectedHeader: JWEHeaderParameters | undefined,
): void {
  if (
    !isDisjoint(protectedHeader, unprotectedHeader, sharedUnprotectedHeader)
  ) {
    throw new JWEInvalid(
      "JWE Protected, JWE Shared Unprotected and JWE Per-Recipient Header Parameter names must be disjoint",
    );
  }
}

/**
 * Validates and normalizes the JOSE headers of a single JWE recipient prior to key management.
 * @param input - Mutable encryption builder state.
 * @param options - Optional JWE encryption options.
 * @param sharedHeadersNormalized - Whether `protectedHeader` and `sharedUnprotectedHeader` were already normalized.
 * @returns Merged JOSE header, optional pre-serialized protected header, and resolved descriptors.
 */
export function checkEncryptHeaders(
  input: EncryptInput,
  options?: EncryptOptions,
  sharedHeadersNormalized = false,
): CheckedEncryptHeaders {
  if (
    !input.protectedHeader &&
    !input.unprotectedHeader &&
    !input.sharedUnprotectedHeader
  ) {
    throw new JWEInvalid(
      "either setProtectedHeader, setUnprotectedHeader, or sharedUnprotectedHeader must be called before #encrypt()",
    );
  }

  if (options !== undefined) {
    input.crit = options.crit;
  }

  if (input.aad !== undefined) {
    assertUint8Array(input.aad, "JWE Additional Authenticated Data");
  }
  if (input.cek !== undefined) {
    assertUint8Array(input.cek, "JWE Content Encryption Key");
  }
  if (input.iv !== undefined) {
    assertUint8Array(input.iv, "JWE Initialization Vector");
  }

  let serializedProtectedHeader: string | undefined;
  if (!sharedHeadersNormalized && input.protectedHeader !== undefined) {
    [input.protectedHeader, serializedProtectedHeader] = serializeJoseHeader(
      input.protectedHeader,
    );
  }
  if (input.unprotectedHeader !== undefined) {
    [input.unprotectedHeader] = serializeJoseHeader(input.unprotectedHeader);
  }
  if (!sharedHeadersNormalized && input.sharedUnprotectedHeader !== undefined) {
    [input.sharedUnprotectedHeader] = serializeJoseHeader(
      input.sharedUnprotectedHeader,
    );
  }

  if (
    input.keyManagementParameters !== undefined &&
    !isPlainObject(input.keyManagementParameters)
  ) {
    throw new TypeError("JWE Key Management Parameters must be an object");
  }

  checkDisjoint(
    input.protectedHeader,
    input.unprotectedHeader,
    input.sharedUnprotectedHeader,
  );

  const joseHeader: JWEHeaderParameters = {
    ...input.protectedHeader,
    ...input.unprotectedHeader,
    ...input.sharedUnprotectedHeader,
  };

  validateCritDuplicates(input.protectedHeader);
  validateCrit(input.crit, input.protectedHeader, joseHeader);
  validateZip(joseHeader, input.protectedHeader);

  const { alg, enc } = joseHeader;
  if (typeof alg !== "string" || !alg) {
    throw new JWEInvalid(
      'JWE "alg" (Algorithm) Header Parameter missing or invalid',
    );
  }
  if (typeof enc !== "string" || !enc) {
    throw new JWEInvalid(
      'JWE "enc" (Encryption Algorithm) Header Parameter missing or invalid',
    );
  }

  const encEntry = resolveJweEncryption(enc);
  const algEntry = tryResolveJweAlgorithm(alg);

  return {
    joseHeader: joseHeader as JWEHeaderParameters & {
      alg: string;
      enc: string;
    },
    serializedProtectedHeader,
    encEntry,
    algEntry,
  };
}

/**
 * Merges generated key management header parameters, computes AAD bytes, and compresses plaintext when `"zip": "DEF"`.
 * @param input - Encryption builder inputs.
 * @param checked - Validated header state.
 * @param parameters - Additional key management header parameters when produced.
 * @returns Final headers, encoded AAD, AAD bytes, and optionally compressed payload.
 */
function prepareEncryptedMembers(
  input: EncryptInput,
  checked: CheckedEncryptHeaders,
  parameters: JWEHeaderParameters | undefined,
): {
  protectedHeader: JWEHeaderParameters | undefined;
  unprotectedHeader: JWEHeaderParameters | undefined;
  encodedProtectedHeader: string;
  encodedAad: string | undefined;
  aadBytes: Uint8Array;
  payload: Uint8Array;
} {
  let protectedHeader = input.protectedHeader;
  let unprotectedHeader = input.unprotectedHeader;

  if (parameters) {
    if (input.unprotectedParameters) {
      unprotectedHeader = unprotectedHeader
        ? { ...unprotectedHeader, ...parameters }
        : parameters;
    } else {
      protectedHeader = protectedHeader
        ? { ...protectedHeader, ...parameters }
        : parameters;
    }
    checkDisjoint(
      protectedHeader,
      unprotectedHeader,
      input.sharedUnprotectedHeader,
    );
  }

  let encodedProtectedHeader = "";
  if (protectedHeader) {
    const headerJson =
      !parameters && checked.serializedProtectedHeader !== undefined
        ? checked.serializedProtectedHeader
        : JSON.stringify(protectedHeader);
    encodedProtectedHeader = encodeBase64url(headerJson);
  }

  const encodedAad = input.aad?.byteLength
    ? encodeBase64url(input.aad)
    : undefined;
  const aadBytes = Buffer.from(
    encodedAad
      ? `${encodedProtectedHeader}.${encodedAad}`
      : encodedProtectedHeader,
    "ascii",
  );
  const payload =
    checked.joseHeader.zip === "DEF"
      ? compressPlaintext(input.plaintext)
      : input.plaintext;

  return {
    protectedHeader,
    unprotectedHeader,
    encodedProtectedHeader,
    encodedAad,
    aadBytes,
    payload,
  };
}

/**
 * Formats encrypted JWE members into a `FlattenedJWE` object.
 * @param ciphertext - Raw ciphertext bytes.
 * @param iv - Raw initialization vector bytes.
 * @param tag - Raw authentication tag bytes.
 * @param encryptedKey - Optional raw encrypted key bytes.
 * @param encodedAad - Optional Base64URL-encoded AAD string.
 * @param protectedHeader - Final protected header object when present.
 * @param encodedProtectedHeader - Base64URL-encoded protected header string.
 * @param sharedUnprotectedHeader - Shared unprotected header object when present.
 * @param unprotectedHeader - Per-recipient unprotected header object when present.
 * @returns Serialized `FlattenedJWE` object.
 */
function buildFlattenedJwe(
  ciphertext: Uint8Array,
  iv: Uint8Array,
  tag: Uint8Array,
  encryptedKey: Uint8Array | undefined,
  encodedAad: string | undefined,
  protectedHeader: JWEHeaderParameters | undefined,
  encodedProtectedHeader: string,
  sharedUnprotectedHeader: JWEHeaderParameters | undefined,
  unprotectedHeader: JWEHeaderParameters | undefined,
): FlattenedJWE {
  const jwe: FlattenedJWE = {
    ciphertext: encodeBase64url(ciphertext),
    iv: encodeBase64url(iv),
    tag: encodeBase64url(tag),
  };
  if (encryptedKey?.byteLength) {
    jwe.encrypted_key = encodeBase64url(encryptedKey);
  }
  if (encodedAad) {
    jwe.aad = encodedAad;
  }
  if (protectedHeader) {
    jwe.protected = encodedProtectedHeader;
  }
  if (sharedUnprotectedHeader) {
    jwe.unprotected = sharedUnprotectedHeader;
  }
  if (unprotectedHeader) {
    jwe.header = unprotectedHeader;
  }
  return jwe;
}

/**
 * Synchronously executes key management and content encryption for already-checked headers.
 * @param input - Collected encryption builder inputs.
 * @param checked - Checked JOSE header state.
 * @param key - Public key or secret to encrypt the JWE with.
 * @returns Serialized `FlattenedJWE` object.
 */
export function encryptJweSync(
  input: EncryptInput,
  checked: CheckedEncryptHeaders,
  key: KeyInput,
): FlattenedJWE {
  const algEntry = checked.algEntry ?? unsupportedJweAlgorithm();
  if (input.cek !== undefined && !isCekTransport(algEntry)) {
    throw new TypeError(
      `setContentEncryptionKey cannot be called with JWE "alg" (Algorithm) Header ${algEntry.alg}`,
    );
  }

  const prepared = prepareKeySync(
    algEntry.family === "dir" ? checked.encEntry : algEntry,
    key,
    "encrypt",
  );
  const [cek, encryptedKey, parameters] = encryptKeyManagementSync(
    algEntry,
    checked.encEntry,
    prepared.runtime,
    checked.joseHeader,
    input.cek,
    input.keyManagementParameters,
  );
  const {
    protectedHeader,
    unprotectedHeader,
    encodedProtectedHeader,
    encodedAad,
    aadBytes,
    payload,
  } = prepareEncryptedMembers(input, checked, parameters);
  const { ciphertext, tag, iv } = encryptContentSync(
    checked.encEntry,
    payload,
    cek,
    input.iv,
    aadBytes,
  );

  return buildFlattenedJwe(
    ciphertext,
    iv,
    tag,
    encryptedKey,
    encodedAad,
    protectedHeader,
    encodedProtectedHeader,
    input.sharedUnprotectedHeader,
    unprotectedHeader,
  );
}

/**
 * Asynchronously executes key management and content encryption for already-checked headers.
 * @param input - Collected encryption builder inputs.
 * @param checked - Checked JOSE header state.
 * @param key - Public key or secret to encrypt the JWE with.
 * @returns Resolved serialized `FlattenedJWE` object.
 */
export async function encryptJwe(
  input: EncryptInput,
  checked: CheckedEncryptHeaders,
  key: KeyInput,
): Promise<FlattenedJWE> {
  if (
    !isNonExtractableCryptoKey(key) &&
    !isNonExtractableCryptoKey(input.keyManagementParameters?.epk)
  ) {
    return encryptJweSync(input, checked, key);
  }

  const algEntry = checked.algEntry ?? unsupportedJweAlgorithm();
  if (input.cek !== undefined && !isCekTransport(algEntry)) {
    throw new TypeError(
      `setContentEncryptionKey cannot be called with JWE "alg" (Algorithm) Header ${algEntry.alg}`,
    );
  }

  const prepared = prepareKey(
    algEntry.family === "dir" ? checked.encEntry : algEntry,
    key,
    "encrypt",
  );
  const [cek, encryptedKey, parameters] = await encryptKeyManagementAsync(
    algEntry,
    checked.encEntry,
    prepared.runtime,
    checked.joseHeader,
    input.cek,
    input.keyManagementParameters,
  );
  const {
    protectedHeader,
    unprotectedHeader,
    encodedProtectedHeader,
    encodedAad,
    aadBytes,
    payload,
  } = prepareEncryptedMembers(input, checked, parameters);
  const { ciphertext, tag, iv } = await encryptContentAsync(
    checked.encEntry,
    payload,
    cek,
    input.iv,
    aadBytes,
  );

  return buildFlattenedJwe(
    ciphertext,
    iv,
    tag,
    encryptedKey,
    encodedAad,
    protectedHeader,
    encodedProtectedHeader,
    input.sharedUnprotectedHeader,
    unprotectedHeader,
  );
}

/**
 * Synchronously validates headers and produces a `FlattenedJWE` object.
 * @param input - Collected encryption builder inputs.
 * @param key - Public key or secret to encrypt the JWE with.
 * @param options - Optional JWE encryption options.
 * @returns Serialized `FlattenedJWE` object.
 */
export function createJweSync(
  input: EncryptInput,
  key: KeyInput,
  options?: EncryptOptions,
): FlattenedJWE {
  return encryptJweSync(input, checkEncryptHeaders(input, options), key);
}

/**
 * Asynchronously validates headers and produces a `FlattenedJWE` object.
 * @param input - Collected encryption builder inputs.
 * @param key - Public key or secret to encrypt the JWE with.
 * @param options - Optional JWE encryption options.
 * @returns Resolved serialized `FlattenedJWE` object.
 */
export async function createJwe(
  input: EncryptInput,
  key: KeyInput,
  options?: EncryptOptions,
): Promise<FlattenedJWE> {
  return await encryptJwe(input, checkEncryptHeaders(input, options), key);
}

/**
 * Converts a single-recipient `FlattenedJWE` into its five-part Compact JWE string.
 * @param jwe - Serialized `FlattenedJWE` object.
 * @returns Five-part period-delimited Compact JWE string.
 */
export function compactJwe(jwe: FlattenedJWE): string {
  return [
    jwe.protected,
    jwe.encrypted_key,
    jwe.iv,
    jwe.ciphertext,
    jwe.tag,
  ].join(".");
}
