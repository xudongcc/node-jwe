import type { KeyObject } from "node:crypto";

import {
  decryptCompact,
  decryptCompactSync,
  type DecryptGetKey,
  type DecryptSyncGetKey,
} from "../../lib/jwe-decrypt.js";
import type {
  CompactDecryptResult,
  DecryptOptions,
  KeyInput,
  ResolvedKey,
} from "../../types.js";

/**
 * Dynamic key resolution callback accepted by asynchronous `compactDecrypt`.
 */
export type CompactDecryptGetKey<
  KeyType extends CryptoKey | KeyObject | Uint8Array =
    CryptoKey | KeyObject | Uint8Array,
> = DecryptGetKey<KeyType>;

/**
 * Synchronous dynamic key resolution callback accepted by `compactDecryptSync`.
 */
export type CompactDecryptSyncGetKey<
  KeyType extends CryptoKey | KeyObject | Uint8Array =
    CryptoKey | KeyObject | Uint8Array,
> = DecryptSyncGetKey<KeyType>;

/**
 * Synchronously decrypts a Compact JWE string or UTF-8 byte array.
 * @param jwe - Compact JWE token.
 * @param key - Private key, secret, or synchronous key resolution callback.
 * @param options - Optional JWE decryption allowlists and limits.
 * @returns Decrypted plaintext bytes and authenticated JWE Protected Header.
 */
export function compactDecryptSync(
  jwe: string | Uint8Array,
  key: KeyInput,
  options?: DecryptOptions,
): CompactDecryptResult;
export function compactDecryptSync<
  KeyType extends CryptoKey | KeyObject | Uint8Array =
    CryptoKey | KeyObject | Uint8Array,
>(
  jwe: string | Uint8Array,
  getKey: CompactDecryptSyncGetKey<KeyType>,
  options?: DecryptOptions,
): CompactDecryptResult & ResolvedKey<KeyType>;
export function compactDecryptSync(
  jwe: string | Uint8Array,
  key: KeyInput | CompactDecryptSyncGetKey,
  options?: DecryptOptions,
): CompactDecryptResult & Partial<ResolvedKey>;
export function compactDecryptSync(
  jwe: string | Uint8Array,
  key: KeyInput | CompactDecryptSyncGetKey,
  options?: DecryptOptions,
): CompactDecryptResult & Partial<ResolvedKey> {
  return decryptCompactSync(jwe, key, options);
}

/**
 * Asynchronously decrypts a Compact JWE string or UTF-8 byte array.
 * @param jwe - Compact JWE token.
 * @param key - Private key, secret, or dynamic key resolution callback.
 * @param options - Optional JWE decryption allowlists and limits.
 * @returns Resolved decrypted plaintext bytes and authenticated JWE Protected Header.
 */
export function compactDecrypt(
  jwe: string | Uint8Array,
  key: KeyInput,
  options?: DecryptOptions,
): Promise<CompactDecryptResult>;
export function compactDecrypt<
  KeyType extends CryptoKey | KeyObject | Uint8Array =
    CryptoKey | KeyObject | Uint8Array,
>(
  jwe: string | Uint8Array,
  getKey: CompactDecryptGetKey<KeyType>,
  options?: DecryptOptions,
): Promise<CompactDecryptResult & ResolvedKey<KeyType>>;
export function compactDecrypt(
  jwe: string | Uint8Array,
  key: KeyInput | CompactDecryptGetKey,
  options?: DecryptOptions,
): Promise<CompactDecryptResult & Partial<ResolvedKey>>;
export async function compactDecrypt(
  jwe: string | Uint8Array,
  key: KeyInput | CompactDecryptGetKey,
  options?: DecryptOptions,
): Promise<CompactDecryptResult & Partial<ResolvedKey>> {
  return await decryptCompact(jwe, key, options);
}
