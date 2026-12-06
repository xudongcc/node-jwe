import type { JWEHeaderParameters } from "../types.js";
import { JOSENotSupported, JWEInvalid } from "../util/errors.js";
import { decodeBase64url, encodeAscii, strictDecoder } from "./buffer-utils.js";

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
 * Checks whether all provided header objects have mutually disjoint property names.
 * @param headers - Header objects to inspect.
 * @returns `true` if no parameter name appears in more than one header.
 */
export function isDisjoint(...headers: (object | undefined)[]): boolean {
  const parameters = new Set<string>();
  for (const header of headers) {
    if (!header) {
      continue;
    }
    for (const parameter of Object.keys(header)) {
      if (parameters.has(parameter)) {
        return false;
      }
      parameters.add(parameter);
    }
  }
  return true;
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
  } catch (cause) {
    throw new JWEInvalid(`Failed to base64url decode the ${label}`, { cause });
  }
}

/**
 * Encodes an ASCII token member (such as JWE AAD input) into bytes, rejecting non-ASCII characters.
 * @param value - ASCII string to encode.
 * @param label - Member label used in `JWEInvalid` diagnostics.
 * @returns ASCII byte array.
 */
export function encodeAsciiMember(value: string, label: string): Uint8Array {
  try {
    return encodeAscii(value);
  } catch (cause) {
    throw new JWEInvalid(`The ${label} is not a valid base64url string`, {
      cause,
    });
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
  ErrorClass: new (message: string, options?: { cause?: unknown }) => Error,
  message: string,
): Record<string, unknown> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(strictDecoder.decode(decodeBase64url(encoded)));
  } catch (cause) {
    throw new ErrorClass(message, { cause });
  }
  if (!isPlainObject(parsed)) {
    throw new ErrorClass(message);
  }
  return parsed;
}

/**
 * Serializes and round-trip normalizes a JOSE header object, ensuring it is a valid JSON object.
 * @param header - JOSE header object to normalize.
 * @returns Tuple of `[normalizedHeader, serializedJson]`.
 */
export function serializeJoseHeader<T extends JWEHeaderParameters>(
  header: T,
): [header: T, serialized: string] {
  let serialized: string;
  let parsed: unknown;
  try {
    serialized = JSON.stringify(header);
    parsed = JSON.parse(serialized);
  } catch (cause) {
    throw new JWEInvalid("JOSE Header is not valid JSON", { cause });
  }
  if (!isPlainObject(parsed)) {
    throw new JWEInvalid("JOSE Header is not a JSON object");
  }
  return [parsed as T, serialized];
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
 * Enforces RFC 7515/7516 producer prohibition against duplicate names in `"crit"`.
 * @param protectedHeader - JWE Protected Header object when present.
 */
export function validateCritDuplicates(
  protectedHeader: JWEHeaderParameters | undefined,
): void {
  const crit = protectedHeader?.crit;
  if (Array.isArray(crit) && new Set(crit).size !== crit.length) {
    throw new JWEInvalid(
      '"crit" (Critical) Header Parameter MUST NOT contain duplicate values',
    );
  }
}

/**
 * Enforces RFC 7516 Section 4.1.13 `"crit"` (Critical) header validation rules across protected and merged headers.
 * @param critOption - Optional map of recognized critical extension header names to required integrity protection.
 * @param protectedHeader - JWE Protected Header object when present.
 * @param joseHeader - Merged JOSE header across protected, shared unprotected, and per-recipient headers.
 */
export function validateCrit(
  critOption: Record<string, boolean> | undefined,
  protectedHeader: JWEHeaderParameters | undefined,
  joseHeader: JWEHeaderParameters,
): void {
  if (joseHeader.crit !== undefined && protectedHeader?.crit === undefined) {
    throw new JWEInvalid(
      '"crit" (Critical) Header Parameter MUST be integrity protected',
    );
  }
  if (protectedHeader?.crit === undefined) {
    return;
  }
  if (
    !Array.isArray(protectedHeader.crit) ||
    protectedHeader.crit.length === 0 ||
    protectedHeader.crit.some(
      (item) => typeof item !== "string" || item.length === 0,
    )
  ) {
    throw new JWEInvalid(
      '"crit" (Critical) Header Parameter MUST be an array of non-empty strings when present',
    );
  }

  for (const parameter of protectedHeader.crit) {
    if (critOption === undefined || !Object.hasOwn(critOption, parameter)) {
      throw new JOSENotSupported(
        `Extension Header Parameter "${parameter}" is not recognized`,
      );
    }
    if (
      !Object.hasOwn(joseHeader, parameter) ||
      joseHeader[parameter] === undefined
    ) {
      throw new JWEInvalid(
        `Extension Header Parameter "${parameter}" is missing`,
      );
    }
    if (
      critOption[parameter] &&
      (!Object.hasOwn(protectedHeader, parameter) ||
        protectedHeader[parameter] === undefined)
    ) {
      throw new JWEInvalid(
        `Extension Header Parameter "${parameter}" MUST be integrity protected`,
      );
    }
  }
}
