import * as base64url from "./util/base64url.js";
import * as errors from "./util/errors.js";

export type {
  CompactDecryptGetKey,
  CompactDecryptSyncGetKey,
} from "./jwe/compact/decrypt.js";
export { compactDecrypt, compactDecryptSync } from "./jwe/compact/decrypt.js";
export { CompactEncrypt } from "./jwe/compact/encrypt.js";
export type {
  FlattenedDecryptGetKey,
  FlattenedDecryptSyncGetKey,
} from "./jwe/flattened/decrypt.js";
export {
  flattenedDecrypt,
  flattenedDecryptSync,
} from "./jwe/flattened/decrypt.js";
export { FlattenedEncrypt } from "./jwe/flattened/encrypt.js";
export type {
  GeneralDecryptGetKey,
  GeneralDecryptSyncGetKey,
} from "./jwe/general/decrypt.js";
export { generalDecrypt, generalDecryptSync } from "./jwe/general/decrypt.js";
export type { Recipient } from "./jwe/general/encrypt.js";
export { GeneralEncrypt } from "./jwe/general/encrypt.js";
export type {
  CompactDecryptResult,
  CompactJWEHeaderParameters,
  CritOption,
  CryptoKey,
  DecryptOptions,
  EncryptOptions,
  FlattenedDecryptResult,
  FlattenedJWE,
  GeneralDecryptResult,
  GeneralJWE,
  GetKeyFunction,
  JoseHeaderParameters,
  JWEContentEncryptionAlgorithm,
  JWEHeaderParameters,
  JWEKeyManagementAlgorithm,
  JWEKeyManagementHeaderParameters,
  JWK,
  JWKKeyType,
  KeyInput,
  KeyObject,
  ProtectedHeaderParameters,
  ResolvedKey,
} from "./types.js";
export { base64url, errors };
export { decodeProtectedHeader } from "./util/decode-protected-header.js";
