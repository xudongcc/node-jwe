import {
  type CompactEncryptInput,
  encryptCompact,
  encryptCompactSync,
} from "../../lib/jwe-encrypt.js";
import { assertNotSet, assertUint8Array } from "../../lib/validate.js";
import type {
  CompactJWEHeaderParameters,
  EncryptOptions,
  JWEKeyManagementHeaderParameters,
  KeyInput,
} from "../../types.js";

/**
 * Builds and encrypts RFC 7516 Compact JWE tokens asynchronously or synchronously.
 */
export class CompactEncrypt {
  readonly #input: CompactEncryptInput;

  /**
   * Creates a new `CompactEncrypt` builder for the given binary plaintext.
   * @param plaintext - Binary representation of the plaintext to encrypt.
   */
  constructor(plaintext: Uint8Array) {
    assertUint8Array(plaintext, "plaintext");
    this.#input = {
      plaintext,
      protectedHeader: undefined,
      cek: undefined,
      iv: undefined,
      keyManagementParameters: undefined,
    };
  }

  /**
   * Sets an explicit Content Encryption Key (intended for deterministic test vectors).
   * @param cek - JWE Content Encryption Key bytes.
   * @returns This `CompactEncrypt` builder.
   */
  setContentEncryptionKey(cek: Uint8Array): this {
    assertNotSet(this.#input.cek, "setContentEncryptionKey");
    this.#input.cek = cek;
    return this;
  }

  /**
   * Sets an explicit Initialization Vector (intended for deterministic test vectors).
   * @param iv - JWE Initialization Vector bytes.
   * @returns This `CompactEncrypt` builder.
   */
  setInitializationVector(iv: Uint8Array): this {
    assertNotSet(this.#input.iv, "setInitializationVector");
    this.#input.iv = iv;
    return this;
  }

  /**
   * Sets the JWE Protected Header on this `CompactEncrypt` builder.
   * @param protectedHeader - JWE Protected Header parameters (`alg`, `enc`, etc.).
   * @returns This `CompactEncrypt` builder.
   */
  setProtectedHeader(protectedHeader: CompactJWEHeaderParameters): this {
    assertNotSet(this.#input.protectedHeader, "setProtectedHeader");
    this.#input.protectedHeader = protectedHeader;
    return this;
  }

  /**
   * Sets JWE Key Management parameters (`apu`, `apv`, `p2c`, `p2s`, `iv`, `epk`).
   * @param parameters - Key management input parameters.
   * @returns This `CompactEncrypt` builder.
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
   * Synchronously encrypts the payload and returns the Compact JWE string.
   * @param key - Public key or secret to encrypt the JWE with.
   * @param options - Optional JWE encryption options.
   * @returns Compact JWE string.
   */
  encryptSync(key: KeyInput, options?: EncryptOptions): string {
    return encryptCompactSync(this.#input, key, options);
  }

  /**
   * Asynchronously encrypts the payload and resolves to the Compact JWE string.
   * @param key - Public key or secret to encrypt the JWE with.
   * @param options - Optional JWE encryption options.
   * @returns Resolved Compact JWE string.
   */
  async encrypt(key: KeyInput, options?: EncryptOptions): Promise<string> {
    return await encryptCompact(this.#input, key, options);
  }
}
