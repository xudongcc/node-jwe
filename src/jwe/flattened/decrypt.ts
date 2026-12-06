import {
  checkRecipient,
  type DecryptGetKey,
  decryptJwe,
  decryptJweSync,
  type DecryptSyncGetKey,
  prepareDecrypt,
  shareJwe,
  snapshotRecipientJwe,
  snapshotSharedJwe,
} from "../../lib/jwe-decrypt.js";
import { isPlainObject } from "../../lib/validate.js";
import type {
  CryptoKey,
  DecryptOptions,
  FlattenedDecryptResult,
  FlattenedJWE,
  JWEHeaderParameters,
  KeyInput,
  KeyObject,
  ResolvedKey,
} from "../../types.js";
import { JWEInvalid } from "../../util/errors.js";

/**
 * Dynamic key resolution callback accepted by asynchronous `flattenedDecrypt`.
 */
export type FlattenedDecryptGetKey<
  KeyType extends CryptoKey | KeyObject | Uint8Array =
    CryptoKey | KeyObject | Uint8Array,
> = DecryptGetKey<JWEHeaderParameters | undefined, KeyType>;

/**
 * Synchronous dynamic key resolution callback accepted by `flattenedDecryptSync`.
 */
export type FlattenedDecryptSyncGetKey<
  KeyType extends CryptoKey | KeyObject | Uint8Array =
    CryptoKey | KeyObject | Uint8Array,
> = DecryptSyncGetKey<JWEHeaderParameters | undefined, KeyType>;

/**
 * Captures and structurally validates a Flattened JWE input object.
 * @param jwe - Candidate Flattened JWE object.
 * @returns Validated snapshot of `jwe`.
 */
function snapshotFlattenedJwe(jwe: unknown): FlattenedJWE {
  if (!isPlainObject(jwe)) {
    throw new JWEInvalid("Flattened JWE must be an object");
  }
  const shared = snapshotSharedJwe(jwe as unknown as FlattenedJWE);
  const [recipient, , error] = snapshotRecipientJwe(jwe);
  if (!recipient) {
    throw error;
  }
  const snapshot: FlattenedJWE = { ...shared, ...recipient };
  checkRecipient(snapshot);
  return snapshot;
}

/**
 * Synchronously authenticates and decrypts a Flattened JWE JSON Serialization object.
 * @param jwe - Flattened JWE object.
 * @param key - Private key, secret, or synchronous key resolution callback.
 * @param options - Optional JWE decryption allowlists and limits.
 * @returns Decrypted plaintext, headers, and optional decoded AAD.
 */
export function flattenedDecryptSync(
  jwe: FlattenedJWE,
  key: KeyInput,
  options?: DecryptOptions,
): FlattenedDecryptResult;
export function flattenedDecryptSync<
  KeyType extends CryptoKey | KeyObject | Uint8Array =
    CryptoKey | KeyObject | Uint8Array,
>(
  jwe: FlattenedJWE,
  getKey: FlattenedDecryptSyncGetKey<KeyType>,
  options?: DecryptOptions,
): FlattenedDecryptResult & ResolvedKey<KeyType>;
export function flattenedDecryptSync(
  jwe: FlattenedJWE,
  key: KeyInput | FlattenedDecryptSyncGetKey,
  options?: DecryptOptions,
): FlattenedDecryptResult & Partial<ResolvedKey>;
export function flattenedDecryptSync(
  jwe: FlattenedJWE,
  key: KeyInput | FlattenedDecryptSyncGetKey,
  options?: DecryptOptions,
): FlattenedDecryptResult & Partial<ResolvedKey> {
  const shared = prepareDecrypt(options);
  const snapshot = snapshotFlattenedJwe(jwe);
  return decryptJweSync(
    snapshot,
    shared,
    key,
    shareJwe(snapshot),
    "flattenedDecryptSync",
  );
}

/**
 * Asynchronously authenticates and decrypts a Flattened JWE JSON Serialization object.
 * @param jwe - Flattened JWE object.
 * @param key - Private key, secret, or dynamic key resolution callback.
 * @param options - Optional JWE decryption allowlists and limits.
 * @returns Resolved decrypted plaintext, headers, and optional decoded AAD.
 */
export function flattenedDecrypt(
  jwe: FlattenedJWE,
  key: KeyInput,
  options?: DecryptOptions,
): Promise<FlattenedDecryptResult>;
export function flattenedDecrypt<
  KeyType extends CryptoKey | KeyObject | Uint8Array =
    CryptoKey | KeyObject | Uint8Array,
>(
  jwe: FlattenedJWE,
  getKey: FlattenedDecryptGetKey<KeyType>,
  options?: DecryptOptions,
): Promise<FlattenedDecryptResult & ResolvedKey<KeyType>>;
export function flattenedDecrypt(
  jwe: FlattenedJWE,
  key: KeyInput | FlattenedDecryptGetKey,
  options?: DecryptOptions,
): Promise<FlattenedDecryptResult & Partial<ResolvedKey>>;
export async function flattenedDecrypt(
  jwe: FlattenedJWE,
  key: KeyInput | FlattenedDecryptGetKey,
  options?: DecryptOptions,
): Promise<FlattenedDecryptResult & Partial<ResolvedKey>> {
  const shared = prepareDecrypt(options);
  const snapshot = snapshotFlattenedJwe(jwe);
  return await decryptJwe(snapshot, shared, key);
}
