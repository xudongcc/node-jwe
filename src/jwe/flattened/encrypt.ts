import {
  createJwe,
  createJweSync,
  type EncryptInput,
} from "../../lib/jwe-encrypt.js";
import { assertNotSet, assertUint8Array } from "../../lib/validate.js";
import type {
  EncryptOptions,
  FlattenedJWE,
  JWEHeaderParameters,
  JWEKeyManagementHeaderParameters,
  KeyInput,
} from "../../types.js";

/**
 * Builds and encrypts RFC 7516 Section 7.2.2 Flattened JWE JSON Serialization tokens asynchronously or synchronously.
 */
export class FlattenedEncrypt {
  readonly #input: EncryptInput;

  /**
   * Creates a new `FlattenedEncrypt` builder for the given binary plaintext.
   * @param plaintext - Binary representation of the plaintext to encrypt.
   */
  constructor(plaintext: Uint8Array) {
    assertUint8Array(plaintext, "plaintext");
    this.#input = { plaintext };
  }

  /**
   * Sets JWE Key Management parameters (`apu`, `apv`, `p2c`, `p2s`, `iv`, `epk`).
   * @param parameters - Key management input parameters.
   * @returns This `FlattenedEncrypt` builder.
   */
  setKeyManagementParameters(
    parameters: JWEKeyManagementHeaderParameters,
  ): this {
    assertNotSet(
      this.#input.keyManagementParameters,
      "setKeyManagementParameters",
    );
    this.#input.keyManagementParameters = parameters;
    return this;
  }

  /**
   * Sets the JWE Protected Header on this `FlattenedEncrypt` builder.
   * @param protectedHeader - JWE Protected Header parameters.
   * @returns This `FlattenedEncrypt` builder.
   */
  setProtectedHeader(protectedHeader: JWEHeaderParameters): this {
    assertNotSet(this.#input.protectedHeader, "setProtectedHeader");
    this.#input.protectedHeader = protectedHeader;
    return this;
  }

  /**
   * Sets the JWE Shared Unprotected Header on this `FlattenedEncrypt` builder.
   * @param sharedUnprotectedHeader - JWE Shared Unprotected Header parameters.
   * @returns This `FlattenedEncrypt` builder.
   */
  setSharedUnprotectedHeader(
    sharedUnprotectedHeader: JWEHeaderParameters,
  ): this {
    assertNotSet(
      this.#input.sharedUnprotectedHeader,
      "setSharedUnprotectedHeader",
    );
    this.#input.sharedUnprotectedHeader = sharedUnprotectedHeader;
    return this;
  }

  /**
   * Sets the JWE Per-Recipient Unprotected Header on this `FlattenedEncrypt` builder.
   * @param unprotectedHeader - JWE Per-Recipient Unprotected Header parameters.
   * @returns This `FlattenedEncrypt` builder.
   */
  setUnprotectedHeader(unprotectedHeader: JWEHeaderParameters): this {
    assertNotSet(this.#input.unprotectedHeader, "setUnprotectedHeader");
    this.#input.unprotectedHeader = unprotectedHeader;
    return this;
  }

  /**
   * Sets Additional Authenticated Data (JWE AAD), which is integrity protected without being encrypted.
   * @param aad - Binary Additional Authenticated Data.
   * @returns This `FlattenedEncrypt` builder.
   */
  setAdditionalAuthenticatedData(aad: Uint8Array): this {
    this.#input.aad = aad;
    return this;
  }

  /**
   * Sets an explicit Content Encryption Key (intended for deterministic test vectors).
   * @param cek - JWE Content Encryption Key bytes.
   * @returns This `FlattenedEncrypt` builder.
   */
  setContentEncryptionKey(cek: Uint8Array): this {
    assertNotSet(this.#input.cek, "setContentEncryptionKey");
    this.#input.cek = cek;
    return this;
  }

  /**
   * Sets an explicit Initialization Vector (intended for deterministic test vectors).
   * @param iv - JWE Initialization Vector bytes.
   * @returns This `FlattenedEncrypt` builder.
   */
  setInitializationVector(iv: Uint8Array): this {
    assertNotSet(this.#input.iv, "setInitializationVector");
    this.#input.iv = iv;
    return this;
  }

  /**
   * Synchronously encrypts the payload and returns the Flattened JWE JSON Serialization object.
   * @param key - Public key or secret to encrypt the JWE with.
   * @param options - Optional JWE encryption options.
   * @returns Serialized `FlattenedJWE` object.
   */
  encryptSync(key: KeyInput, options?: EncryptOptions): FlattenedJWE {
    return createJweSync({ ...this.#input }, key, options);
  }

  /**
   * Asynchronously encrypts the payload and resolves to the Flattened JWE JSON Serialization object.
   * @param key - Public key or secret to encrypt the JWE with.
   * @param options - Optional JWE encryption options.
   * @returns Resolved serialized `FlattenedJWE` object.
   */
  async encrypt(
    key: KeyInput,
    options?: EncryptOptions,
  ): Promise<FlattenedJWE> {
    return await createJwe({ ...this.#input }, key, options);
  }
}
