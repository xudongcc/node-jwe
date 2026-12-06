/**
 * Shared key metadata fields carried by JOSE algorithm descriptors, independent of JWE/JWS family.
 */
export interface KeyDescriptor {
  /** JWA algorithm identifier (`"alg"` or `"enc"`). */
  alg: string;
  /** Accepted JWK `"kty"` (Key Type) values. */
  kty: readonly string[];
  /** `true` for symmetric secret-key algorithms; `false` for asymmetric algorithms. */
  secret: boolean;
  /** WebCrypto algorithm shape used for key validation and `CryptoKey` compatibility. */
  subtle: {
    name: string;
    hash?: string;
    length?: number;
  };
  /** Expected JWK `"key_ops"` values ordered as `[encrypt, decrypt]`. */
  ops: readonly [
    encrypt: string | readonly string[] | undefined,
    decrypt: string | readonly string[] | undefined,
  ];
}
