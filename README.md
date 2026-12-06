# node-jwe

Zero-dependency synchronous and asynchronous [RFC 7516](https://www.rfc-editor.org/rfc/rfc7516) Compact JSON Web Encryption (JWE) for Node.js, powered natively by `node:crypto` and `node:zlib` with 1:1 [`jose`](https://github.com/panva/jose) Compact JWE API compatibility.

## Features

- **1:1 `jose` Compact JWE compatibility**: `CompactEncrypt`, `compactDecrypt`, `decodeProtectedHeader`, `base64url`, and `errors`.
- **Synchronous APIs**: `CompactEncrypt.prototype.encryptSync` and `compactDecryptSync` for synchronous contexts such as ORM custom column types and serializers.
- **Zero runtime dependencies**: Built exclusively on Node.js `node:crypto` and `node:zlib`.
- **Full RFC 7518 JWE algorithm matrix**:
  - `alg`: `dir`, `A128KW`, `A192KW`, `A256KW`, `A128GCMKW`, `A192GCMKW`, `A256GCMKW`, `RSA-OAEP`, `RSA-OAEP-256`, `RSA-OAEP-384`, `RSA-OAEP-512`, `ECDH-ES`, `ECDH-ES+A128KW`, `ECDH-ES+A192KW`, `ECDH-ES+A256KW`, `PBES2-HS256+A128KW`, `PBES2-HS384+A192KW`, `PBES2-HS512+A256KW`
  - `enc`: `A128GCM`, `A192GCM`, `A256GCM`, `A128CBC-HS256`, `A192CBC-HS384`, `A256CBC-HS512`
  - `zip`: `DEF` (raw DEFLATE with configurable `maxDecompressedByteLength` bomb protection)

## Installation

```bash
pnpm add node-jwe
# or
npm install node-jwe
```

Requires Node.js `>= 24.0.0`.

## Usage

### Synchronous Encrypt & Decrypt

```ts
import { randomBytes } from "node:crypto";
import { CompactEncrypt, compactDecryptSync } from "node-jwe";

const secret = randomBytes(32);

const jwe = new CompactEncrypt(new TextEncoder().encode("hello world"))
  .setProtectedHeader({ alg: "dir", enc: "A256GCM" })
  .encryptSync(secret);

const { plaintext, protectedHeader } = compactDecryptSync(jwe, secret, {
  keyManagementAlgorithms: ["dir"],
  contentEncryptionAlgorithms: ["A256GCM"],
});

console.log(new TextDecoder().decode(plaintext)); // "hello world"
```

### Asynchronous Encrypt & Decrypt (with Dynamic Key Resolution)

```ts
import { generateKeyPairSync } from "node:crypto";
import { CompactEncrypt, compactDecrypt } from "node-jwe";

const { publicKey, privateKey } = generateKeyPairSync("ec", {
  namedCurve: "P-256",
});

const jwe = await new CompactEncrypt(new TextEncoder().encode("confidential"))
  .setProtectedHeader({ alg: "ECDH-ES+A256KW", enc: "A256GCM", kid: "ec-1" })
  .encrypt(publicKey);

const { plaintext, key } = await compactDecrypt(
  jwe,
  async (protectedHeader) => {
    if (protectedHeader.kid === "ec-1") {
      return privateKey;
    }
    throw new Error("Unknown key ID");
  },
  {
    keyManagementAlgorithms: ["ECDH-ES+A256KW"],
    contentEncryptionAlgorithms: ["A256GCM"],
  },
);
```

## License

[MIT](./LICENSE)
