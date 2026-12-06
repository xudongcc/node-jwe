import * as base64url from "./util/base64url.js";
import * as errors from "./util/errors.js";

export type {
  CompactDecryptGetKey,
  CompactDecryptSyncGetKey,
} from "./jwe/compact/decrypt.js";
export { compactDecrypt, compactDecryptSync } from "./jwe/compact/decrypt.js";
export { CompactEncrypt } from "./jwe/compact/encrypt.js";
export type {
  CompactDecryptResult,
  CompactJWEHeaderParameters,
  CritOption,
  DecryptOptions,
  EncryptOptions,
  FlattenedJWE,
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
