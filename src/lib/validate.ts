import type { CompactJWEHeaderParameters } from "../types.js";
import { JOSENotSupported, JWEInvalid } from "../util/errors.js";
import { decodeBase64url, strictDecoder } from "./buffer-utils.js";
import { validateZip } from "./deflate.js";

/**
 * Checks whether a value is a plain JSON object (`Object.prototype` or `null` prototype).
 * @param value - Candidate value to check.
 * @returns `true` if `value` is a plain object.
 */
export function isPlainObject(
  value: unknown,
): value is Record<string, unknown> {
  if (
    typeof value !== "object" ||
    value === null ||
    Object.prototype.toString.call(value) !== "[object Object]"
  ) {
    return false;
  }
  const proto = Object.getPrototypeOf(value) as object | null;
  return proto === null || Object.getPrototypeOf(proto) === null;
}

/**
 * Asserts that a builder setter has not already been invoked.
 * @param value - Current builder slot value.
 * @param methodName - Name of the setter method for diagnostics.
 */
export function assertNotSet(value: unknown, methodName: string): void {
  if (value !== undefined) {
    throw new TypeError(`${methodName} can only be called once`);
  }
}

/**
 * Asserts that `value` is a `Uint8Array` instance.
 * @param value - Candidate value to check.
 * @param label - Human-readable label for `TypeError` diagnostics.
 */
export function assertUint8Array(
  value: unknown,
  label: string,
): asserts value is Uint8Array {
  if (!(value instanceof Uint8Array)) {
    throw new TypeError(`${label} must be an instance of Uint8Array`);
  }
}

/**
 * Decodes a Base64URL JWE member or throws `JWEInvalid` with a member-specific message.
 * @param value - Base64URL string for a JWE member.
 * @param label - Member label used in diagnostics.
 * @returns Decoded byte array.
 */
export function decodeJweMember(value: string, label: string): Uint8Array {
  try {
    return decodeBase64url(value);
  } catch {
    throw new JWEInvalid(`Failed to base64url decode the ${label}`);
  }
}

/**
 * Base64URL-decodes, strictly UTF-8-decodes, and JSON-parses a JOSE header object.
 * @param encoded - Base64URL-encoded JOSE header string.
 * @param ErrorClass - Error constructor to throw on failure.
 * @param message - Diagnostic message passed to `ErrorClass`.
 * @returns Parsed plain JSON header object.
 */
export function parseJoseHeader(
  encoded: string,
  ErrorClass: new (message: string) => Error,
  message: string,
): Record<string, unknown> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(strictDecoder.decode(decodeBase64url(encoded)));
  } catch {
    throw new ErrorClass(message);
  }
  if (!isPlainObject(parsed)) {
    throw new ErrorClass(message);
  }
  return parsed;
}

/**
 * Validates an algorithm allowlist option array (`keyManagementAlgorithms` / `contentEncryptionAlgorithms`).
 * @param optionName - Option name used in `TypeError` diagnostics.
 * @param algorithms - Optional list of algorithm identifiers.
 * @returns Set of allowed algorithm identifiers, or `undefined` when omitted.
 */
export function validateAlgorithmOption(
  optionName: string,
  algorithms?: string[],
): Set<string> | undefined {
  if (
    algorithms !== undefined &&
    (!Array.isArray(algorithms) ||
      algorithms.some((item) => typeof item !== "string"))
  ) {
    throw new TypeError(`"${optionName}" option must be an array of strings`);
  }
  return algorithms ? new Set(algorithms) : undefined;
}

/**
 * Validates and normalizes JWE headers, `"crit"`, `"zip"`, `"alg"`, and `"enc"` parameters.
 * @param protectedHeader - Caller-supplied or parsed JWE Protected Header.
 * @param crit - Optional map of recognized critical extension header parameters.
 * @param isProducer - Whether this validation runs during encryption (`true`) or decryption (`false`).
 * @returns Normalized protected header, optional serialized JSON string, `alg`, and `enc`.
 */
export function validateJweHeaders(
  protectedHeader: CompactJWEHeaderParameters,
  crit: Record<string, boolean> | undefined,
  isProducer: true,
): {
  header: CompactJWEHeaderParameters;
  serializedHeader: string;
  alg: string;
  enc: string;
};
export function validateJweHeaders(
  protectedHeader: CompactJWEHeaderParameters,
  crit: Record<string, boolean> | undefined,
  isProducer: false,
): {
  header: CompactJWEHeaderParameters;
  serializedHeader: undefined;
  alg: string;
  enc: string;
};
export function validateJweHeaders(
  protectedHeader: CompactJWEHeaderParameters,
  crit: Record<string, boolean> | undefined,
  isProducer: boolean,
): {
  header: CompactJWEHeaderParameters;
  serializedHeader: string | undefined;
  alg: string;
  enc: string;
} {
  let header = protectedHeader;
  let serializedHeader: string | undefined;
  if (isProducer) {
    let parsed: unknown;
    try {
      serializedHeader = JSON.stringify(protectedHeader);
      parsed = JSON.parse(serializedHeader);
    } catch (cause) {
      throw new JWEInvalid("JOSE Header is not valid JSON", { cause });
    }
    if (!isPlainObject(parsed)) {
      throw new JWEInvalid("JOSE Header is not a JSON object");
    }
    header = parsed as CompactJWEHeaderParameters;
    if (
      Array.isArray(header.crit) &&
      new Set(header.crit).size !== header.crit.length
    ) {
      throw new JWEInvalid(
        '"crit" (Critical) Header Parameter MUST NOT contain duplicate values',
      );
    }
  }

  if (header.crit !== undefined) {
    if (
      !Array.isArray(header.crit) ||
      header.crit.length === 0 ||
      header.crit.some((item) => typeof item !== "string" || item.length === 0)
    ) {
      throw new JWEInvalid(
        '"crit" (Critical) Header Parameter MUST be an array of non-empty strings when present',
      );
    }
    for (const parameter of header.crit) {
      if (crit === undefined || !Object.hasOwn(crit, parameter)) {
        throw new JOSENotSupported(
          `Extension Header Parameter "${parameter}" is not recognized`,
        );
      }
      if (
        !Object.hasOwn(header, parameter) ||
        header[parameter] === undefined
      ) {
        throw new JWEInvalid(
          `Extension Header Parameter "${parameter}" is missing`,
        );
      }
    }
  }

  validateZip(header);

  const { alg, enc } = header;
  if (typeof alg !== "string" || !alg) {
    throw new JWEInvalid(
      isProducer
        ? 'JWE "alg" (Algorithm) Header Parameter missing or invalid'
        : "missing JWE Algorithm (alg) in JWE Header",
    );
  }
  if (typeof enc !== "string" || !enc) {
    throw new JWEInvalid(
      isProducer
        ? 'JWE "enc" (Encryption Algorithm) Header Parameter missing or invalid'
        : "missing JWE Encryption Algorithm (enc) in JWE Header",
    );
  }

  return {
    header,
    serializedHeader,
    alg,
    enc,
  };
}
