import {
  isCekTransport,
  tryResolveJweAlgorithm,
} from "../../lib/jwe-algorithms.js";
import {
  checkRecipient,
  type DecryptGetKey,
  decryptJwe,
  decryptJweSync,
  type DecryptShared,
  type DecryptSyncGetKey,
  prepareDecrypt,
  type RecipientJweSnapshot,
  type SharedJwe,
  type SharedJweMembers,
  shareJwe,
  snapshotRecipientJwe,
  snapshotSharedJwe,
} from "../../lib/jwe-decrypt.js";
import { isPlainObject } from "../../lib/validate.js";
import type {
  CryptoKey,
  DecryptOptions,
  FlattenedJWE,
  GeneralDecryptResult,
  GeneralJWE,
  JWEHeaderParameters,
  KeyInput,
  KeyObject,
  ResolvedKey,
} from "../../types.js";
import { JWEDecryptionFailed, JWEInvalid } from "../../util/errors.js";

/**
 * Dynamic key resolution callback accepted by asynchronous `generalDecrypt`.
 */
export type GeneralDecryptGetKey<
  KeyType extends CryptoKey | KeyObject | Uint8Array =
    CryptoKey | KeyObject | Uint8Array,
> = DecryptGetKey<JWEHeaderParameters | undefined, KeyType>;

/**
 * Synchronous dynamic key resolution callback accepted by `generalDecryptSync`.
 */
export type GeneralDecryptSyncGetKey<
  KeyType extends CryptoKey | KeyObject | Uint8Array =
    CryptoKey | KeyObject | Uint8Array,
> = DecryptSyncGetKey<JWEHeaderParameters | undefined, KeyType>;

const SYNC_PROMISE_ERROR =
  "generalDecryptSync key resolver must not return a Promise; use generalDecrypt instead";

/**
 * Validates the outer structure, shared members, and multi-recipient mode invariants of a General JWE.
 * @param jwe - Candidate General JWE object.
 * @param options - Optional JWE decryption options.
 * @returns Pre-validated decryption options, shared members, decoded shared token, and recipient snapshots.
 */
function prepareGeneralDecrypt(
  jwe: unknown,
  options?: DecryptOptions,
): {
  shared: DecryptShared;
  sharedJwe: SharedJweMembers;
  token: SharedJwe;
  recipientSnapshots: RecipientJweSnapshot[];
} {
  if (!isPlainObject(jwe)) {
    throw new JWEInvalid("General JWE must be an object");
  }

  const inputRecipients = jwe.recipients;
  if (!Array.isArray(inputRecipients)) {
    throw new JWEInvalid("JWE Recipients missing or incorrect type");
  }

  const recipients = Array.from(inputRecipients);
  if (!recipients.every(isPlainObject)) {
    throw new JWEInvalid("JWE Recipients missing or incorrect type");
  }
  if (recipients.length === 0) {
    throw new JWEInvalid("JWE Recipients has no members");
  }

  const shared = prepareDecrypt(options);
  let sharedJwe: SharedJweMembers;
  let token: SharedJwe;
  try {
    sharedJwe = snapshotSharedJwe(jwe as unknown as GeneralJWE);
    token = shareJwe(sharedJwe);
  } catch {
    throw new JWEDecryptionFailed();
  }

  const recipientSnapshots = recipients.map((recipient) =>
    snapshotRecipientJwe(recipient),
  );
  if (recipients.length > 1) {
    for (const [, headerAlg] of recipientSnapshots) {
      const alg =
        token.protectedHeader?.alg ?? headerAlg ?? sharedJwe.unprotected?.alg;
      const algEntry =
        typeof alg === "string" ? tryResolveJweAlgorithm(alg) : undefined;
      if (algEntry && !isCekTransport(algEntry)) {
        throw new JWEInvalid(
          `"${algEntry.alg}" alg may only have a single recipient`,
        );
      }
    }
  }

  return {
    shared,
    sharedJwe,
    token,
    recipientSnapshots,
  };
}

/**
 * Synchronously authenticates and decrypts a General JWE JSON Serialization object,
 * returning the plaintext and headers from the first recipient that succeeds.
 * @param jwe - General JWE object.
 * @param key - Private key, secret, or synchronous key resolution callback.
 * @param options - Optional JWE decryption allowlists and limits.
 * @returns Decrypted plaintext, headers, and optional decoded AAD.
 */
export function generalDecryptSync(
  jwe: GeneralJWE,
  key: KeyInput,
  options?: DecryptOptions,
): GeneralDecryptResult;
export function generalDecryptSync<
  KeyType extends CryptoKey | KeyObject | Uint8Array =
    CryptoKey | KeyObject | Uint8Array,
>(
  jwe: GeneralJWE,
  getKey: GeneralDecryptSyncGetKey<KeyType>,
  options?: DecryptOptions,
): GeneralDecryptResult & ResolvedKey<KeyType>;
export function generalDecryptSync(
  jwe: GeneralJWE,
  key: KeyInput | GeneralDecryptSyncGetKey,
  options?: DecryptOptions,
): GeneralDecryptResult & Partial<ResolvedKey>;
export function generalDecryptSync(
  jwe: GeneralJWE,
  key: KeyInput | GeneralDecryptSyncGetKey,
  options?: DecryptOptions,
): GeneralDecryptResult & Partial<ResolvedKey> {
  const { shared, sharedJwe, token, recipientSnapshots } =
    prepareGeneralDecrypt(jwe, options);

  for (const [recipient] of recipientSnapshots) {
    if (!recipient) {
      continue;
    }
    try {
      const flattened: FlattenedJWE = { ...sharedJwe, ...recipient };
      checkRecipient(flattened);
      return decryptJweSync(
        flattened,
        shared,
        key,
        token,
        "generalDecryptSync",
      );
    } catch (error) {
      if (error instanceof TypeError && error.message === SYNC_PROMISE_ERROR) {
        throw error;
      }
    }
  }
  throw new JWEDecryptionFailed();
}

/**
 * Asynchronously authenticates and decrypts a General JWE JSON Serialization object,
 * returning the plaintext and headers from the first recipient that succeeds.
 * @param jwe - General JWE object.
 * @param key - Private key, secret, or dynamic key resolution callback.
 * @param options - Optional JWE decryption allowlists and limits.
 * @returns Resolved decrypted plaintext, headers, and optional decoded AAD.
 */
export function generalDecrypt(
  jwe: GeneralJWE,
  key: KeyInput,
  options?: DecryptOptions,
): Promise<GeneralDecryptResult>;
export function generalDecrypt<
  KeyType extends CryptoKey | KeyObject | Uint8Array =
    CryptoKey | KeyObject | Uint8Array,
>(
  jwe: GeneralJWE,
  getKey: GeneralDecryptGetKey<KeyType>,
  options?: DecryptOptions,
): Promise<GeneralDecryptResult & ResolvedKey<KeyType>>;
export function generalDecrypt(
  jwe: GeneralJWE,
  key: KeyInput | GeneralDecryptGetKey,
  options?: DecryptOptions,
): Promise<GeneralDecryptResult & Partial<ResolvedKey>>;
export async function generalDecrypt(
  jwe: GeneralJWE,
  key: KeyInput | GeneralDecryptGetKey,
  options?: DecryptOptions,
): Promise<GeneralDecryptResult & Partial<ResolvedKey>> {
  const { shared, sharedJwe, token, recipientSnapshots } =
    prepareGeneralDecrypt(jwe, options);

  for (const [recipient] of recipientSnapshots) {
    if (!recipient) {
      continue;
    }
    try {
      const flattened: FlattenedJWE = { ...sharedJwe, ...recipient };
      checkRecipient(flattened);
      return await decryptJwe(flattened, shared, key, token);
    } catch {
      // Continue trying remaining recipients; collapse failures into JWEDecryptionFailed
    }
  }
  throw new JWEDecryptionFailed();
}
