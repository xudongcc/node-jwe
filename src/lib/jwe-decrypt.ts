import type { KeyObject as NodeKeyObject } from "node:crypto";

import type {
  CompactDecryptResult,
  CryptoKey,
  DecryptOptions,
  FlattenedDecryptResult,
  FlattenedJWE,
  GeneralJWE,
  GetKeyFunction,
  JWEHeaderParameters,
  JWK,
  KeyInput,
  KeyObject,
  ResolvedKey,
} from "../types.js";
import {
  JOSEAlgNotAllowed,
  JOSENotSupported,
  JWEInvalid,
} from "../util/errors.js";
import { decoder, randomBytesSync } from "./buffer-utils.js";
import {
  decryptContentAsync,
  decryptContentSync,
} from "./content-encryption.js";
import { decompressPlaintext, validateZip } from "./deflate.js";
import {
  isCekTransport,
  type JweAlgorithmDescriptor,
  type JweEncryptionDescriptor,
  resolveJweEncryption,
  tryResolveJweAlgorithm,
  unsupportedJweAlgorithm,
} from "./jwe-algorithms.js";
import {
  isCryptoKey,
  isNonExtractableCryptoKey,
  prepareKey,
  prepareKeySync,
} from "./key.js";
import {
  decryptKeyManagementAsync,
  decryptKeyManagementSync,
} from "./key-management.js";
import {
  decodeJweMember,
  encodeAsciiMember,
  isDisjoint,
  isPlainObject,
  parseJoseHeader,
  validateAlgorithmOption,
  validateCrit,
} from "./validate.js";

const EMPTY_BYTES = new Uint8Array(0);

/**
 * Dynamic key resolution callback accepted by asynchronous JWE decryption functions.
 */
export type DecryptGetKey<
  IProtectedHeader = JWEHeaderParameters | undefined,
  KeyType extends CryptoKey | KeyObject | Uint8Array =
    CryptoKey | KeyObject | Uint8Array,
> = GetKeyFunction<IProtectedHeader, FlattenedJWE, KeyType | KeyObject | JWK>;

/**
 * Synchronous dynamic key resolution callback accepted by synchronous JWE decryption functions.
 */
export type DecryptSyncGetKey<
  IProtectedHeader = JWEHeaderParameters | undefined,
  KeyType extends CryptoKey | KeyObject | Uint8Array =
    CryptoKey | KeyObject | Uint8Array,
> = (
  protectedHeader: IProtectedHeader,
  token: FlattenedJWE,
) => KeyType | KeyObject | JWK;

/**
 * Pre-validated decryption allowlists and resource limits shared across recipients.
 */
export interface DecryptShared {
  allowedAlgs: Set<string> | undefined;
  allowedEncs: Set<string> | undefined;
  crit: Record<string, boolean> | undefined;
  maxPBES2Count: number | undefined;
  maxDecompressedLength: number | undefined;
}

/**
 * Decoded JWE members shared across all recipients of a General or Flattened JWE.
 */
export interface SharedJwe {
  protectedHeader: JWEHeaderParameters | undefined;
  ciphertext: Uint8Array;
  iv: Uint8Array | undefined;
  tag: Uint8Array | undefined;
  aadBytes: Uint8Array;
}

/**
 * Snapshot of the raw shared JSON members of a Flattened or General JWE.
 */
export type SharedJweMembers = Pick<
  FlattenedJWE,
  "aad" | "ciphertext" | "iv" | "protected" | "tag" | "unprotected"
>;

/**
 * Snapshot of a single recipient's raw JSON members.
 */
export type RecipientJweMembers = Pick<
  FlattenedJWE,
  "encrypted_key" | "header"
>;

/**
 * Result of snapshotting a single recipient entry without reading getters multiple times.
 */
export type RecipientJweSnapshot =
  | [members: RecipientJweMembers, headerAlg: unknown, error?: never]
  | [members: undefined, headerAlg: unknown, error: unknown];

/**
 * Validates `DecryptOptions` up front prior to inspecting JWE token contents.
 * @param options - Optional JWE decryption options.
 * @returns Validated `DecryptShared` state.
 */
export function prepareDecrypt(options?: DecryptOptions): DecryptShared {
  const allowedAlgs = options
    ? validateAlgorithmOption(
        "keyManagementAlgorithms",
        options.keyManagementAlgorithms,
      )
    : undefined;
  const allowedEncs = options
    ? validateAlgorithmOption(
        "contentEncryptionAlgorithms",
        options.contentEncryptionAlgorithms,
      )
    : undefined;
  const { crit, maxPBES2Count, maxDecompressedLength } = options ?? {};

  if (
    maxPBES2Count !== undefined &&
    maxPBES2Count !== Infinity &&
    (!Number.isSafeInteger(maxPBES2Count) || maxPBES2Count < 1)
  ) {
    throw new TypeError(
      "maxPBES2Count must be a positive safe integer or Infinity",
    );
  }

  const decompressionLimit = maxDecompressedLength ?? 250_000;
  if (
    decompressionLimit !== 0 &&
    decompressionLimit !== Infinity &&
    (!Number.isSafeInteger(decompressionLimit) || decompressionLimit < 1)
  ) {
    throw new TypeError(
      "maxDecompressedLength must be 0, a positive safe integer, or Infinity",
    );
  }

  return {
    allowedAlgs,
    allowedEncs,
    crit,
    maxPBES2Count,
    maxDecompressedLength,
  };
}

/**
 * Captures and validates the shared JSON members of a Flattened or General JWE.
 * @param jwe - Candidate Flattened or General JWE object.
 * @returns Validated `SharedJweMembers` snapshot.
 */
export function snapshotSharedJwe(
  jwe: FlattenedJWE | GeneralJWE,
): SharedJweMembers {
  const {
    aad,
    ciphertext,
    iv,
    protected: encodedProtected,
    tag,
    unprotected,
  } = jwe;
  if (iv !== undefined && (typeof iv !== "string" || !iv)) {
    throw new JWEInvalid("JWE Initialization Vector incorrect type");
  }
  if (typeof ciphertext !== "string") {
    throw new JWEInvalid("JWE Ciphertext missing or incorrect type");
  }
  if (tag !== undefined && (typeof tag !== "string" || !tag)) {
    throw new JWEInvalid("JWE Authentication Tag incorrect type");
  }
  if (encodedProtected !== undefined && typeof encodedProtected !== "string") {
    throw new JWEInvalid("JWE Protected Header incorrect type");
  }
  if (aad !== undefined && (typeof aad !== "string" || !aad)) {
    throw new JWEInvalid("JWE AAD incorrect type");
  }
  if (unprotected !== undefined && !isPlainObject(unprotected)) {
    throw new JWEInvalid("JWE Shared Unprotected Header incorrect type");
  }

  return {
    aad,
    ciphertext,
    iv,
    protected: encodedProtected,
    tag,
    unprotected: unprotected === undefined ? undefined : { ...unprotected },
  };
}

/**
 * Captures a single recipient's `header` and `encrypted_key` members without evaluating getters twice.
 * @param recipient - Candidate recipient JSON object.
 * @returns Snapshot tuple containing captured members (or captured getter error) and `header.alg`.
 */
export function snapshotRecipientJwe(
  recipient: RecipientJweMembers,
): RecipientJweSnapshot {
  let header: JWEHeaderParameters | undefined;
  let headerAlg: unknown;
  try {
    const { header: inputHeader } = recipient;
    if (isPlainObject(inputHeader)) {
      headerAlg = inputHeader.alg;
      const parameters = Object.keys(inputHeader);
      if (!parameters.includes("alg")) {
        headerAlg = undefined;
      }
      header = Object.fromEntries(
        parameters.map((parameter) => [
          parameter,
          parameter === "alg" ? headerAlg : inputHeader[parameter],
        ]),
      );
    } else {
      header = inputHeader;
    }
    const { encrypted_key: encryptedKey } = recipient;
    return [{ encrypted_key: encryptedKey, header }, headerAlg];
  } catch (error) {
    return [undefined, headerAlg, error];
  }
}

/**
 * Validates structural types of a single recipient's `encrypted_key`, `header`, and overall JOSE header presence.
 * @param jwe - Candidate recipient `FlattenedJWE` snapshot.
 */
export function checkRecipient(jwe: FlattenedJWE): void {
  const { encrypted_key: encryptedKey, header } = jwe;
  if (encryptedKey !== undefined && typeof encryptedKey !== "string") {
    throw new JWEInvalid("JWE Encrypted Key incorrect type");
  }
  if (header !== undefined && !isPlainObject(header)) {
    throw new JWEInvalid("JWE Per-Recipient Unprotected Header incorrect type");
  }
  if (
    jwe.protected === undefined &&
    header === undefined &&
    jwe.unprotected === undefined
  ) {
    throw new JWEInvalid("JOSE Header missing");
  }
}

/**
 * Decodes and parses the shared JWE members once across recipients.
 * @param jwe - Validated `SharedJweMembers` snapshot.
 * @returns Decoded `SharedJwe` components.
 */
export function shareJwe(jwe: SharedJweMembers): SharedJwe {
  const { protected: encodedProtected, ciphertext, iv, tag, aad } = jwe;
  const protectedHeader =
    encodedProtected !== undefined
      ? (parseJoseHeader(
          encodedProtected,
          JWEInvalid,
          "JWE Protected Header is invalid",
        ) as JWEHeaderParameters)
      : undefined;

  return {
    protectedHeader,
    ciphertext: decodeJweMember(ciphertext, "ciphertext"),
    iv: iv !== undefined ? decodeJweMember(iv, "iv") : undefined,
    tag: tag !== undefined ? decodeJweMember(tag, "tag") : undefined,
    aadBytes: encodeAsciiMember(
      (encodedProtected ?? "") + (aad !== undefined ? `.${aad}` : ""),
      "aad",
    ),
  };
}

interface ValidatedRecipientContext {
  joseHeader: JWEHeaderParameters;
  alg: string;
  selected: JweAlgorithmDescriptor | undefined;
  encEntry: JweEncryptionDescriptor;
  hasEncryptedKey: boolean;
  encryptedKey: Uint8Array;
}

/**
 * Validates merged JOSE headers, allowlists, and `encrypted_key` encoding for a single JWE recipient.
 * @param jwe - Recipient `FlattenedJWE` snapshot.
 * @param shared - Pre-validated decryption options.
 * @param protectedHeader - Parsed JWE Protected Header when present.
 * @returns Validated recipient context ready for key resolution.
 */
function validateRecipientHeaders(
  jwe: FlattenedJWE,
  shared: DecryptShared,
  protectedHeader: JWEHeaderParameters | undefined,
): ValidatedRecipientContext {
  const { header, unprotected, encrypted_key: encodedKey } = jwe;
  let joseHeader: JWEHeaderParameters;
  if (header !== undefined || unprotected !== undefined) {
    if (!isDisjoint(protectedHeader, header, unprotected)) {
      throw new JWEInvalid(
        "JWE Protected, JWE Unprotected Header, and JWE Per-Recipient Unprotected Header Parameter names must be disjoint",
      );
    }
    joseHeader = { ...protectedHeader, ...header, ...unprotected };
  } else {
    joseHeader = { ...protectedHeader };
  }

  validateCrit(shared.crit, protectedHeader, joseHeader);
  validateZip(joseHeader, protectedHeader);

  const { alg, enc } = joseHeader;
  if (typeof alg !== "string" || !alg) {
    throw new JWEInvalid("missing JWE Algorithm (alg) in JWE Header");
  }

  const selected = tryResolveJweAlgorithm(alg);
  if (encodedKey === "" && (!selected || !isCekTransport(selected))) {
    throw new JWEInvalid("JWE Encrypted Key incorrect type");
  }

  if (typeof enc !== "string" || !enc) {
    throw new JWEInvalid(
      "missing JWE Encryption Algorithm (enc) in JWE Header",
    );
  }

  if (
    (shared.allowedAlgs && !shared.allowedAlgs.has(alg)) ||
    (!shared.allowedAlgs && alg.startsWith("PBES2"))
  ) {
    throw new JOSEAlgNotAllowed(
      '"alg" (Algorithm) Header Parameter value not allowed',
    );
  }
  if (shared.allowedEncs && !shared.allowedEncs.has(enc)) {
    throw new JOSEAlgNotAllowed(
      '"enc" (Encryption Algorithm) Header Parameter value not allowed',
    );
  }

  const encEntry = resolveJweEncryption(enc);
  const cekTransport = selected !== undefined && isCekTransport(selected);
  const hasEncryptedKey = encodedKey !== undefined;
  let encryptedKey: Uint8Array = EMPTY_BYTES;
  if (encodedKey !== undefined) {
    try {
      encryptedKey = decodeJweMember(encodedKey, "encrypted_key");
    } catch (error) {
      if (!cekTransport) {
        throw error;
      }
    }
  }

  return {
    joseHeader,
    alg,
    selected,
    encEntry,
    hasEncryptedKey,
    encryptedKey,
  };
}

/**
 * Applies optional DEFLATE decompression and constructs the `FlattenedDecryptResult` object.
 * @param decrypted - Authenticated decrypted payload bytes.
 * @param jwe - Recipient `FlattenedJWE` snapshot.
 * @param protectedHeader - Parsed JWE Protected Header when present.
 * @param joseHeader - Merged JOSE header object.
 * @param maxDecompressedLength - Optional decompression limit.
 * @param resolvedKey - Prepared resolved key when a dynamic `getKey` function was used.
 * @param usedResolver - Whether a dynamic `getKey` function was invoked.
 * @returns Final `FlattenedDecryptResult`.
 */
function buildDecryptResult(
  decrypted: Uint8Array,
  jwe: FlattenedJWE,
  protectedHeader: JWEHeaderParameters | undefined,
  joseHeader: JWEHeaderParameters,
  maxDecompressedLength: number | undefined,
  resolvedKey: CryptoKey | NodeKeyObject | Uint8Array,
  usedResolver: boolean,
): FlattenedDecryptResult & Partial<ResolvedKey> {
  const plaintext =
    joseHeader.zip === "DEF"
      ? decompressPlaintext(decrypted, maxDecompressedLength)
      : decrypted;
  const { aad, unprotected, header } = jwe;
  return {
    plaintext,
    ...(protectedHeader && { protectedHeader }),
    ...(aad !== undefined && {
      additionalAuthenticatedData: decodeJweMember(aad, "aad"),
    }),
    ...(unprotected && { sharedUnprotectedHeader: unprotected }),
    ...(header && { unprotectedHeader: header }),
    ...(usedResolver && { key: resolvedKey }),
  };
}

/**
 * Executes synchronous key unwrapping, Bleichenbacher fallback, AEAD decryption, and decompression
 * for a validated JWE recipient and prepared synchronous key.
 * @param jwe - Recipient `FlattenedJWE` snapshot.
 * @param token - Decoded shared JWE components.
 * @param ctx - Validated recipient header context.
 * @param algEntry - Resolved JWE key management descriptor.
 * @param runtimeKey - Prepared `Uint8Array` or `KeyObject` key.
 * @param resolvedKey - Value to expose on `result.key` when `usedResolver` is `true`.
 * @param usedResolver - Whether a dynamic `getKey` function was used.
 * @param shared - Pre-validated decryption options.
 * @returns Final `FlattenedDecryptResult`.
 */
function executeDecryptSync(
  jwe: FlattenedJWE,
  token: SharedJwe,
  ctx: ValidatedRecipientContext,
  algEntry: JweAlgorithmDescriptor,
  runtimeKey: NodeKeyObject | Uint8Array,
  resolvedKey: CryptoKey | NodeKeyObject | Uint8Array,
  usedResolver: boolean,
  shared: DecryptShared,
): FlattenedDecryptResult & Partial<ResolvedKey> {
  let cek: NodeKeyObject | Uint8Array;
  try {
    cek = decryptKeyManagementSync(
      algEntry,
      ctx.encEntry,
      runtimeKey,
      ctx.encryptedKey,
      ctx.hasEncryptedKey,
      ctx.joseHeader,
      shared.maxPBES2Count,
    );
    if (
      isCekTransport(algEntry) &&
      (cek as Uint8Array).byteLength << 3 !== ctx.encEntry.cekBits
    ) {
      cek = randomBytesSync(ctx.encEntry.cekBits >> 3);
    }
  } catch (error) {
    if (
      error instanceof TypeError ||
      error instanceof JWEInvalid ||
      error instanceof JOSENotSupported
    ) {
      throw error;
    }
    cek = randomBytesSync(ctx.encEntry.cekBits >> 3);
  }

  const decrypted = decryptContentSync(
    ctx.encEntry,
    cek,
    token.ciphertext,
    token.iv,
    token.tag,
    token.aadBytes,
  );
  return buildDecryptResult(
    decrypted,
    jwe,
    token.protectedHeader,
    ctx.joseHeader,
    shared.maxDecompressedLength,
    resolvedKey,
    usedResolver,
  );
}

/**
 * Checks whether a value returned by a synchronous key resolver is a Promise / thenable.
 * @param value - Value returned by a synchronous `getKey` callback.
 * @returns `true` if `value` is a thenable object.
 */
export function isPromiseLike(value: unknown): boolean {
  return (
    typeof value === "object" &&
    value !== null &&
    "then" in value &&
    typeof (value as { then?: unknown }).then === "function"
  );
}

/**
 * Synchronously authenticates and decrypts a single JWE recipient.
 * @param jwe - Recipient `FlattenedJWE` snapshot.
 * @param shared - Pre-validated decryption options.
 * @param key - Private key, secret, or synchronous key resolution callback.
 * @param token - Optional pre-decoded shared JWE members (reused across General JWE recipients).
 * @param syncApiName - Function name used when rejecting Promise-returning `getKey` callbacks.
 * @returns Decrypted `FlattenedDecryptResult`.
 */
export function decryptJweSync(
  jwe: FlattenedJWE,
  shared: DecryptShared,
  key: KeyInput | DecryptSyncGetKey<any>,
  token: SharedJwe = shareJwe(jwe),
  syncApiName = "flattenedDecryptSync",
): FlattenedDecryptResult & Partial<ResolvedKey> {
  const ctx = validateRecipientHeaders(jwe, shared, token.protectedHeader);

  let resolvedInput: unknown = key;
  let usedResolver = false;
  if (typeof key === "function") {
    resolvedInput = key(token.protectedHeader, jwe);
    if (isPromiseLike(resolvedInput)) {
      throw new TypeError(
        `${syncApiName} key resolver must not return a Promise; use ${syncApiName.slice(0, -4)} instead`,
      );
    }
    usedResolver = true;
  }

  const algEntry = ctx.selected ?? unsupportedJweAlgorithm();
  const prepared = prepareKeySync(
    algEntry.family === "dir" ? ctx.encEntry : algEntry,
    resolvedInput,
    "decrypt",
  );

  return executeDecryptSync(
    jwe,
    token,
    ctx,
    algEntry,
    prepared.runtime,
    prepared.resolved,
    usedResolver,
    shared,
  );
}

/**
 * Asynchronously authenticates and decrypts a single JWE recipient.
 * @param jwe - Recipient `FlattenedJWE` snapshot.
 * @param shared - Pre-validated decryption options.
 * @param key - Private key, secret, or asynchronous key resolution callback.
 * @param token - Optional pre-decoded shared JWE members (reused across General JWE recipients).
 * @returns Resolved decrypted `FlattenedDecryptResult`.
 */
export async function decryptJwe(
  jwe: FlattenedJWE,
  shared: DecryptShared,
  key: KeyInput | DecryptGetKey<any>,
  token: SharedJwe = shareJwe(jwe),
): Promise<FlattenedDecryptResult & Partial<ResolvedKey>> {
  if (typeof key !== "function" && !isNonExtractableCryptoKey(key)) {
    return decryptJweSync(jwe, shared, key, token);
  }

  const ctx = validateRecipientHeaders(jwe, shared, token.protectedHeader);

  let resolvedInput: unknown = key;
  let usedResolver = false;
  if (typeof key === "function") {
    resolvedInput = await key(token.protectedHeader, jwe);
    usedResolver = true;
  }

  const algEntry = ctx.selected ?? unsupportedJweAlgorithm();
  const prepared = prepareKey(
    algEntry.family === "dir" ? ctx.encEntry : algEntry,
    resolvedInput,
    "decrypt",
  );

  if (!isCryptoKey(prepared.runtime)) {
    return executeDecryptSync(
      jwe,
      token,
      ctx,
      algEntry,
      prepared.runtime,
      prepared.resolved,
      usedResolver,
      shared,
    );
  }

  let cek: CryptoKey | Uint8Array;
  try {
    cek = await decryptKeyManagementAsync(
      algEntry,
      ctx.encEntry,
      prepared.runtime,
      ctx.encryptedKey,
      ctx.hasEncryptedKey,
      ctx.joseHeader,
      shared.maxPBES2Count,
    );
    if (
      isCekTransport(algEntry) &&
      (cek as Uint8Array).byteLength << 3 !== ctx.encEntry.cekBits
    ) {
      cek = randomBytesSync(ctx.encEntry.cekBits >> 3);
    }
  } catch (error) {
    if (
      error instanceof TypeError ||
      error instanceof JWEInvalid ||
      error instanceof JOSENotSupported
    ) {
      throw error;
    }
    cek = randomBytesSync(ctx.encEntry.cekBits >> 3);
  }

  const decrypted = await decryptContentAsync(
    ctx.encEntry,
    cek,
    token.ciphertext,
    token.iv,
    token.tag,
    token.aadBytes,
  );
  return buildDecryptResult(
    decrypted,
    jwe,
    token.protectedHeader,
    ctx.joseHeader,
    shared.maxDecompressedLength,
    prepared.resolved,
    usedResolver,
  );
}

/**
 * Parses a five-part Compact JWE string or UTF-8 byte array into a `FlattenedJWE` structure.
 * @param jwe - Candidate Compact JWE string or UTF-8 bytes.
 * @returns Equivalent single-recipient `FlattenedJWE` structure.
 */
function parseCompactJweToken(jwe: unknown): FlattenedJWE {
  let rawJwe = jwe;
  if (rawJwe instanceof Uint8Array) {
    rawJwe = decoder.decode(rawJwe);
  }
  if (typeof rawJwe !== "string") {
    throw new JWEInvalid("Compact JWE must be a string or Uint8Array");
  }
  const parts = rawJwe.split(".");
  if (parts.length !== 5) {
    throw new JWEInvalid("Invalid Compact JWE");
  }
  const [protectedPart, encryptedKeyPart, ivPart, ciphertextPart, tagPart] =
    parts;
  return {
    ciphertext: ciphertextPart,
    iv: ivPart || undefined,
    protected: protectedPart,
    tag: tagPart || undefined,
    encrypted_key: encryptedKeyPart || undefined,
  };
}

/**
 * Synchronously authenticates and decrypts a Compact JWE string or UTF-8 byte array.
 * @param jwe - Compact JWE token.
 * @param key - Private key, secret, or synchronous key resolution callback.
 * @param options - Optional JWE decryption allowlists and limits.
 * @returns Decrypted plaintext, protected header, and optional resolved key.
 */
export function decryptCompactSync(
  jwe: string | Uint8Array,
  key: KeyInput | DecryptSyncGetKey<any>,
  options?: DecryptOptions,
): CompactDecryptResult & Partial<ResolvedKey> {
  const shared = prepareDecrypt(options);
  const flattened = parseCompactJweToken(jwe);
  return decryptJweSync(
    flattened,
    shared,
    key,
    shareJwe(flattened),
    "compactDecryptSync",
  ) as CompactDecryptResult & Partial<ResolvedKey>;
}

/**
 * Asynchronously authenticates and decrypts a Compact JWE string or UTF-8 byte array.
 * @param jwe - Compact JWE token.
 * @param key - Private key, secret, or dynamic key resolution callback.
 * @param options - Optional JWE decryption allowlists and limits.
 * @returns Resolved decrypted plaintext, protected header, and optional resolved key.
 */
export async function decryptCompact(
  jwe: string | Uint8Array,
  key: KeyInput | DecryptGetKey<any>,
  options?: DecryptOptions,
): Promise<CompactDecryptResult & Partial<ResolvedKey>> {
  const shared = prepareDecrypt(options);
  const flattened = parseCompactJweToken(jwe);
  return (await decryptJwe(flattened, shared, key)) as CompactDecryptResult &
    Partial<ResolvedKey>;
}
