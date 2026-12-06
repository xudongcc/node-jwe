import { generateKeyPairSync, randomBytes } from "node:crypto";

import * as jose from "jose";

import type {
  FlattenedDecryptGetKey,
  FlattenedDecryptResult,
  FlattenedJWE,
  GeneralDecryptGetKey,
  GeneralDecryptResult,
  GeneralJWE,
  Recipient,
} from "../../src/index.js";
import {
  decodeProtectedHeader,
  errors,
  flattenedDecrypt,
  flattenedDecryptSync,
  FlattenedEncrypt,
  generalDecrypt,
  generalDecryptSync,
  GeneralEncrypt,
} from "../../src/index.js";

const encoder = new TextEncoder();
const plaintext = encoder.encode(
  "It’s a dangerous business, Frodo, going out your door.",
);
const aad = encoder.encode("The Fellowship of the Ring");
const secret16 = new Uint8Array(16).fill(0x11);
const secret32 = new Uint8Array(32).fill(0x22);
const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 });
const ec = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
const x25519 = generateKeyPairSync("x25519");

describe("Flattened and General JWE JSON Serializations (1:1 parity with jose)", () => {
  it("supports bidirectional FlattenedEncrypt / flattenedDecrypt / flattenedDecryptSync interop with jose", async () => {
    // Type-level bidirectional assignability with jose
    const checkFlattenedToken: jose.FlattenedJWE = {} as FlattenedJWE;
    const checkBackFlattenedToken: FlattenedJWE = checkFlattenedToken;
    expect(checkBackFlattenedToken).toBeDefined();

    type AssertAssignable<A, B extends A> = [A, B];
    const typeChecks: [
      AssertAssignable<FlattenedDecryptResult, jose.FlattenedDecryptResult>,
      AssertAssignable<jose.FlattenedDecryptResult, FlattenedDecryptResult>,
      AssertAssignable<GeneralDecryptResult, jose.GeneralDecryptResult>,
      AssertAssignable<jose.GeneralDecryptResult, GeneralDecryptResult>,
      AssertAssignable<GeneralJWE, jose.GeneralJWE>,
      AssertAssignable<jose.GeneralJWE, GeneralJWE>,
      AssertAssignable<FlattenedDecryptGetKey, jose.FlattenedDecryptGetKey>,
      AssertAssignable<GeneralDecryptGetKey, jose.GeneralDecryptGetKey>,
    ] = [] as never;
    expect(typeChecks).toEqual([]);

    // 1. Sync FlattenedEncrypt with protected + sharedUnprotected + perRecipient + AAD + zip -> jose.flattenedDecrypt
    const cek = randomBytes(32);
    const iv = randomBytes(12);
    const flatSync = new FlattenedEncrypt(plaintext)
      .setProtectedHeader({ enc: "A256GCM", zip: "DEF" })
      .setSharedUnprotectedHeader({ jku: "https://example.com/jwks.json" })
      .setUnprotectedHeader({ alg: "RSA-OAEP-256", kid: "rsa-1" })
      .setAdditionalAuthenticatedData(aad)
      .setContentEncryptionKey(cek)
      .setInitializationVector(iv)
      .encryptSync(rsa.publicKey);

    expect(decodeProtectedHeader(flatSync)).toEqual({
      enc: "A256GCM",
      zip: "DEF",
    });

    const joseRes = await jose.flattenedDecrypt(flatSync, rsa.privateKey);
    const syncRes = flattenedDecryptSync(flatSync, rsa.privateKey);
    const asyncRes = await flattenedDecrypt(flatSync, rsa.privateKey);

    for (const res of [joseRes, syncRes, asyncRes]) {
      expect(res.plaintext).toEqual(plaintext);
      expect(res.additionalAuthenticatedData).toEqual(aad);
      expect(res.protectedHeader).toEqual({ enc: "A256GCM", zip: "DEF" });
      expect(res.sharedUnprotectedHeader).toEqual({
        jku: "https://example.com/jwks.json",
      });
      expect(res.unprotectedHeader).toEqual({
        alg: "RSA-OAEP-256",
        kid: "rsa-1",
      });
    }

    // 2. jose.FlattenedEncrypt with unprotected-only header & empty AAD -> node-jwe flattenedDecryptSync / flattenedDecrypt
    const joseUnprotectedOnly = await new jose.FlattenedEncrypt(plaintext)
      .setUnprotectedHeader({ alg: "dir", enc: "A256GCM" })
      .setAdditionalAuthenticatedData(new Uint8Array(0))
      .encrypt(secret32);
    expect(joseUnprotectedOnly.protected).toBeUndefined();
    expect(joseUnprotectedOnly.aad).toBeUndefined();

    const syncUnprotRes = flattenedDecryptSync(
      joseUnprotectedOnly,
      (protHdr, token) => {
        expect(protHdr).toBeUndefined();
        expect(token.header).toEqual({ alg: "dir", enc: "A256GCM" });
        return secret32;
      },
    );
    expect(syncUnprotRes.plaintext).toEqual(plaintext);
    expect(syncUnprotRes.protectedHeader).toBeUndefined();
    expect(syncUnprotRes.additionalAuthenticatedData).toBeUndefined();
    expect(syncUnprotRes.key).toBe(secret32);

    // 3. FlattenedEncrypt with ECDH-ES+A128KW and unprotected-only header (epk lands in protected header per jose)
    const flatEcdh = await new FlattenedEncrypt(plaintext)
      .setUnprotectedHeader({ alg: "ECDH-ES+A128KW", enc: "A128GCM" })
      .setKeyManagementParameters({ apu: encoder.encode("Alice") })
      .encrypt(ec.publicKey);
    expect(flatEcdh.protected).toBeDefined();
    expect(
      (await jose.flattenedDecrypt(flatEcdh, ec.privateKey)).plaintext,
    ).toEqual(plaintext);

    // Non-extractable CryptoKey on async FlattenedEncrypt & flattenedDecrypt
    const nonExtPub = ec.publicKey.toCryptoKey(
      { name: "ECDH", namedCurve: "P-256" },
      true,
      [],
    ) as unknown as CryptoKey;
    const nonExtPriv = ec.privateKey.toCryptoKey(
      { name: "ECDH", namedCurve: "P-256" },
      false,
      ["deriveBits"],
    ) as unknown as CryptoKey;
    const nonExtEpk = generateKeyPairSync("ec", {
      namedCurve: "prime256v1",
    }).privateKey.toCryptoKey({ name: "ECDH", namedCurve: "P-256" }, false, [
      "deriveBits",
    ]) as unknown as CryptoKey;

    const asyncNonExtFlat = await new FlattenedEncrypt(plaintext)
      .setProtectedHeader({ alg: "ECDH-ES+A128KW", enc: "A128GCM" })
      .setKeyManagementParameters({ epk: nonExtEpk })
      .setAdditionalAuthenticatedData(aad)
      .encrypt(nonExtPub);

    const decNonExt = await flattenedDecrypt(
      asyncNonExtFlat,
      async () => nonExtPriv,
    );
    expect(decNonExt.plaintext).toEqual(plaintext);
    expect(decNonExt.additionalAuthenticatedData).toEqual(aad);
    expect(decNonExt.key).toBe(nonExtPriv);
  });

  it("supports multi-recipient and single-recipient GeneralEncrypt / generalDecrypt / generalDecryptSync interop with jose", async () => {
    // 1. Multi-recipient sync GeneralEncrypt (RSA + ECDH + AES-KW) -> jose.generalDecrypt & node-jwe generalDecryptSync
    const generalBuilder = new GeneralEncrypt(plaintext)
      .setProtectedHeader({ enc: "A256GCM", zip: "DEF" })
      .setSharedUnprotectedHeader({ cty: "text/plain" })
      .setAdditionalAuthenticatedData(aad);

    const r1: Recipient = generalBuilder
      .addRecipient(rsa.publicKey)
      .setUnprotectedHeader({ alg: "RSA-OAEP-256", kid: "r-rsa" });
    const r2 = r1
      .addRecipient(ec.publicKey)
      .setUnprotectedHeader({ alg: "ECDH-ES+A128KW", kid: "r-ec" })
      .setKeyManagementParameters({ apv: encoder.encode("Bob") });
    expect(r2.done()).toBe(generalBuilder);

    const generalJwe = r2
      .addRecipient(secret16)
      .setUnprotectedHeader({ alg: "A128KW", kid: "r-kw" })
      .encryptSync();

    expect(generalJwe.recipients).toHaveLength(3);

    // Every recipient decrypts identically in both jose and node-jwe (sync + async)
    for (const [key, expectedKid] of [
      [rsa.privateKey, "r-rsa"],
      [ec.privateKey, "r-ec"],
      [secret16, "r-kw"],
    ] as const) {
      const fromJose = await jose.generalDecrypt(generalJwe, key);
      const fromSync = generalDecryptSync(generalJwe, key);
      const fromAsync = await generalDecrypt(generalJwe, key);
      for (const res of [fromJose, fromSync, fromAsync]) {
        expect(res.plaintext).toEqual(plaintext);
        expect(res.additionalAuthenticatedData).toEqual(aad);
        expect(res.protectedHeader).toEqual({ enc: "A256GCM", zip: "DEF" });
        expect(res.sharedUnprotectedHeader).toEqual({ cty: "text/plain" });
        expect(res.unprotectedHeader?.kid).toBe(expectedKid);
      }
    }

    // Dynamic getKey resolver selects matching recipient by header.kid
    const resolvedGeneral = generalDecryptSync(generalJwe, (_prot, token) => {
      if (token.header?.kid === "r-kw") {
        return secret16;
      }
      throw new Error("skip non-matching recipient");
    });
    expect(resolvedGeneral.plaintext).toEqual(plaintext);
    expect(resolvedGeneral.unprotectedHeader?.kid).toBe("r-kw");
    expect(resolvedGeneral.key).toBe(secret16);

    const asyncResolvedGeneral = await generalDecrypt(
      generalJwe,
      async (_prot, token) => {
        if (token.header?.kid === "r-ec") {
          return ec.privateKey;
        }
        throw new Error("skip non-matching recipient");
      },
    );
    expect(asyncResolvedGeneral.plaintext).toEqual(plaintext);
    expect(asyncResolvedGeneral.unprotectedHeader?.kid).toBe("r-ec");

    // 2. Single-recipient GeneralEncrypt with direct mode ("dir" & "ECDH-ES")
    const singleDirGeneral = await new GeneralEncrypt(plaintext)
      .setProtectedHeader({ alg: "dir", enc: "A256GCM" })
      .addRecipient(secret32)
      .encrypt();
    expect(singleDirGeneral.recipients).toEqual([{}]);
    expect(generalDecryptSync(singleDirGeneral, secret32).plaintext).toEqual(
      plaintext,
    );
    expect(
      (await jose.generalDecrypt(singleDirGeneral, secret32)).plaintext,
    ).toEqual(plaintext);

    // Single-recipient GeneralEncrypt with per-recipient header only (no encrypted_key for dir, with header)
    const singleDirWithHeader = new GeneralEncrypt(plaintext)
      .addRecipient(secret32)
      .setUnprotectedHeader({ alg: "dir", enc: "A256GCM", kid: "d1" })
      .encryptSync();
    expect(singleDirWithHeader.recipients).toEqual([
      { header: { alg: "dir", enc: "A256GCM", kid: "d1" } },
    ]);
    expect(generalDecryptSync(singleDirWithHeader, secret32).plaintext).toEqual(
      plaintext,
    );

    // 3. Async GeneralEncrypt with non-extractable CryptoKey recipient
    const nonExtKw = await crypto.subtle.importKey(
      "raw",
      secret16,
      { name: "AES-KW", length: 128 },
      false,
      ["wrapKey", "unwrapKey"],
    );
    const asyncGeneral = await new GeneralEncrypt(plaintext)
      .setProtectedHeader({ enc: "A128GCM" })
      .addRecipient(x25519.publicKey)
      .setUnprotectedHeader({ alg: "ECDH-ES+A128KW" })
      .addRecipient(nonExtKw)
      .setUnprotectedHeader({ alg: "A128KW" })
      .encrypt();

    expect((await generalDecrypt(asyncGeneral, nonExtKw)).plaintext).toEqual(
      plaintext,
    );
    expect(
      (await jose.generalDecrypt(asyncGeneral, x25519.privateKey)).plaintext,
    ).toEqual(plaintext);

    // Recipient 2 with generated parameters (e.g. A128GCMKW) & no explicit unprotectedHeader, plus async non-extractable dir & shared-alg recipients
    const generalGeneratedParamsOnly = new GeneralEncrypt(plaintext)
      .setProtectedHeader({ enc: "A128GCM" })
      .setSharedUnprotectedHeader({ alg: "A128GCMKW" })
      .addRecipient(secret16)
      .addRecipient(secret16)
      .encryptSync();
    expect(generalGeneratedParamsOnly.recipients[1].header?.iv).toBeTypeOf(
      "string",
    );
    expect(
      generalDecryptSync(generalGeneratedParamsOnly, secret16).plaintext,
    ).toEqual(plaintext);

    // Async GeneralEncrypt with shared A128KW (no per-recipient header or parameters on recipient 2)
    const asyncSharedKw = await new GeneralEncrypt(plaintext)
      .setProtectedHeader({ enc: "A128GCM" })
      .setSharedUnprotectedHeader({ alg: "A128KW" })
      .addRecipient(nonExtKw)
      .addRecipient(secret16)
      .encrypt();
    expect(asyncSharedKw.recipients[0].header).toBeUndefined();
    expect(asyncSharedKw.recipients[1].header).toBeUndefined();
    expect(generalDecryptSync(asyncSharedKw, secret16).plaintext).toEqual(
      plaintext,
    );

    // Single-recipient async GeneralEncrypt with dir + non-extractable AES-GCM CryptoKey (no encrypted_key, no header)
    const nonExtGcm256 = await crypto.subtle.importKey(
      "raw",
      secret32,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"],
    );
    const asyncSingleDir = await new GeneralEncrypt(plaintext)
      .setProtectedHeader({ alg: "dir", enc: "A256GCM" })
      .addRecipient(nonExtGcm256)
      .encrypt();
    expect(asyncSingleDir.recipients).toEqual([{}]);
    expect(
      (await generalDecrypt(asyncSingleDir, nonExtGcm256)).plaintext,
    ).toEqual(plaintext);

    // Unknown alg on async non-extractable FlattenedEncrypt & GeneralEncrypt
    await expect(
      new FlattenedEncrypt(plaintext)
        .setProtectedHeader({ alg: "UNKNOWN", enc: "A256GCM" })
        .encrypt(nonExtGcm256),
    ).rejects.toThrow(
      'Invalid or unsupported "alg" (JWE Algorithm) header value',
    );
    expect(() =>
      new GeneralEncrypt(plaintext)
        .setProtectedHeader({ alg: "UNKNOWN", enc: "A256GCM" })
        .addRecipient(secret32)
        .encryptSync(),
    ).toThrow('Invalid or unsupported "alg" (JWE Algorithm) header value');
  });

  it("enforces all RFC 7516 structural, disjointness, crit, zip, AAD, and multi-recipient validation rules 1:1 with jose", async () => {
    // Setter duplicate call guards
    expect(() => new FlattenedEncrypt("bad" as never)).toThrow(
      "plaintext must be an instance of Uint8Array",
    );
    const fe = new FlattenedEncrypt(plaintext)
      .setProtectedHeader({ alg: "dir", enc: "A256GCM" })
      .setSharedUnprotectedHeader({ cty: "a" })
      .setUnprotectedHeader({ typ: "b" })
      .setKeyManagementParameters({})
      .setContentEncryptionKey(secret32)
      .setInitializationVector(new Uint8Array(12));
    expect(() => fe.setProtectedHeader({ alg: "dir", enc: "A256GCM" })).toThrow(
      "setProtectedHeader can only be called once",
    );
    expect(() => fe.setSharedUnprotectedHeader({})).toThrow(
      "setSharedUnprotectedHeader can only be called once",
    );
    expect(() => fe.setUnprotectedHeader({})).toThrow(
      "setUnprotectedHeader can only be called once",
    );
    expect(() => fe.setKeyManagementParameters({})).toThrow(
      "setKeyManagementParameters can only be called once",
    );
    expect(() => fe.setContentEncryptionKey(secret32)).toThrow(
      "setContentEncryptionKey can only be called once",
    );
    expect(() => fe.setInitializationVector(new Uint8Array(12))).toThrow(
      "setInitializationVector can only be called once",
    );
    expect(() => fe.encryptSync(secret32)).toThrow(
      'setContentEncryptionKey cannot be called with JWE "alg" (Algorithm) Header dir',
    );
    await expect(
      new FlattenedEncrypt(plaintext)
        .setProtectedHeader({ alg: "dir", enc: "A256GCM" })
        .setContentEncryptionKey(secret32)
        .encrypt(
          await crypto.subtle.importKey(
            "raw",
            secret32,
            { name: "AES-GCM", length: 256 },
            false,
            ["encrypt"],
          ),
        ),
    ).rejects.toThrow(
      'setContentEncryptionKey cannot be called with JWE "alg" (Algorithm) Header dir',
    );

    // Missing all headers on FlattenedEncrypt
    expect(() => new FlattenedEncrypt(plaintext).encryptSync(secret32)).toThrow(
      "either setProtectedHeader, setUnprotectedHeader, or sharedUnprotectedHeader must be called before #encrypt()",
    );
    // Invalid AAD type
    expect(() =>
      new FlattenedEncrypt(plaintext)
        .setProtectedHeader({ alg: "dir", enc: "A256GCM" })
        .setAdditionalAuthenticatedData("not-bytes" as never)
        .encryptSync(secret32),
    ).toThrow(
      "JWE Additional Authenticated Data must be an instance of Uint8Array",
    );

    // Disjoint header names on encrypt (input & post-key-management parameter collision)
    expect(() =>
      new FlattenedEncrypt(plaintext)
        .setProtectedHeader({ alg: "dir", enc: "A256GCM", kid: "1" })
        .setUnprotectedHeader({ kid: "2" })
        .encryptSync(secret32),
    ).toThrow(
      "JWE Protected, JWE Shared Unprotected and JWE Per-Recipient Header Parameter names must be disjoint",
    );
    expect(() =>
      new FlattenedEncrypt(plaintext)
        .setProtectedHeader({ alg: "A128GCMKW", enc: "A128GCM" })
        .setUnprotectedHeader({ tag: "collision" })
        .encryptSync(secret16),
    ).toThrow(
      "JWE Protected, JWE Shared Unprotected and JWE Per-Recipient Header Parameter names must be disjoint",
    );

    // crit & zip must be integrity-protected in protected header
    expect(() =>
      new FlattenedEncrypt(plaintext)
        .setUnprotectedHeader({
          alg: "dir",
          enc: "A256GCM",
          crit: ["x"],
          x: 1,
        })
        .encryptSync(secret32, { crit: { x: false } }),
    ).toThrow('"crit" (Critical) Header Parameter MUST be integrity protected');

    expect(() =>
      new FlattenedEncrypt(plaintext)
        .setProtectedHeader({ alg: "dir", enc: "A256GCM", crit: ["x"] })
        .setUnprotectedHeader({ x: 1 })
        .encryptSync(secret32, { crit: { x: true } }),
    ).toThrow('Extension Header Parameter "x" MUST be integrity protected');

    // crit with optional protection (crit: { x: false }) allows x in unprotected header!
    const optionalCritJwe = new FlattenedEncrypt(plaintext)
      .setProtectedHeader({ alg: "dir", enc: "A256GCM", crit: ["x"] })
      .setUnprotectedHeader({ x: 1 })
      .encryptSync(secret32, { crit: { x: false } });
    expect(
      flattenedDecryptSync(optionalCritJwe, secret32, { crit: { x: false } })
        .plaintext,
    ).toEqual(plaintext);
    expect(() =>
      flattenedDecryptSync(optionalCritJwe, secret32, { crit: { x: true } }),
    ).toThrow('Extension Header Parameter "x" MUST be integrity protected');

    expect(() =>
      new FlattenedEncrypt(plaintext)
        .setUnprotectedHeader({ alg: "dir", enc: "A256GCM", zip: "DEF" })
        .encryptSync(secret32),
    ).toThrow(
      'JWE "zip" (Compression Algorithm) Header Parameter MUST be in a protected header.',
    );

    // Flattened decrypt structural error checks
    expect(() => flattenedDecryptSync(null as never, secret32)).toThrow(
      "Flattened JWE must be an object",
    );
    expect(() =>
      flattenedDecryptSync({ ciphertext: 123 } as never, secret32),
    ).toThrow("JWE Ciphertext missing or incorrect type");
    expect(() =>
      flattenedDecryptSync({ ciphertext: "AA", iv: "" }, secret32),
    ).toThrow("JWE Initialization Vector incorrect type");
    expect(() =>
      flattenedDecryptSync({ ciphertext: "AA", tag: "" }, secret32),
    ).toThrow("JWE Authentication Tag incorrect type");
    expect(() =>
      flattenedDecryptSync(
        { ciphertext: "AA", protected: 123 } as never,
        secret32,
      ),
    ).toThrow("JWE Protected Header incorrect type");
    expect(() =>
      flattenedDecryptSync({ ciphertext: "AA", aad: "" }, secret32),
    ).toThrow("JWE AAD incorrect type");
    expect(() =>
      flattenedDecryptSync(
        { ciphertext: "AA", unprotected: [] } as never,
        secret32,
      ),
    ).toThrow("JWE Shared Unprotected Header incorrect type");
    expect(() =>
      flattenedDecryptSync(
        {
          ciphertext: "AA",
          unprotected: { alg: "dir", enc: "A256GCM" },
          encrypted_key: 123,
        } as never,
        secret32,
      ),
    ).toThrow("JWE Encrypted Key incorrect type");
    expect(() =>
      flattenedDecryptSync(
        {
          ciphertext: "AA",
          unprotected: { alg: "dir", enc: "A256GCM" },
          encrypted_key: "",
        },
        secret32,
      ),
    ).toThrow("JWE Encrypted Key incorrect type");
    expect(() =>
      flattenedDecryptSync(
        {
          ciphertext: "AA",
          unprotected: { alg: "dir", enc: "A256GCM" },
          header: [] as never,
        },
        secret32,
      ),
    ).toThrow("JWE Per-Recipient Unprotected Header incorrect type");
    expect(() => flattenedDecryptSync({ ciphertext: "AA" }, secret32)).toThrow(
      "JOSE Header missing",
    );
    expect(() =>
      flattenedDecryptSync(
        {
          ciphertext: "AA",
          unprotected: { alg: "dir", enc: "A256GCM" },
          header: { alg: "dir" },
        },
        secret32,
      ),
    ).toThrow(
      "JWE Protected, JWE Unprotected Header, and JWE Per-Recipient Unprotected Header Parameter names must be disjoint",
    );

    // Non-ASCII AAD & non-base64url AAD after AEAD check
    expect(() =>
      flattenedDecryptSync(
        {
          ciphertext: "AA",
          iv: "AAAAAAAAAAAAAAAA",
          tag: "AAAAAAAAAAAAAAAAAAAAAA",
          aad: "非ASCII",
          unprotected: { alg: "dir", enc: "A256GCM" },
        },
        secret32,
      ),
    ).toThrow("The aad is not a valid base64url string");

    // Throwing getter on Flattened JWE recipient property propagates cleanly
    const throwingGetterFlat = {
      ciphertext: "AA",
      get header(): never {
        throw new RangeError("getter boom");
      },
    } as unknown as FlattenedJWE;
    expect(() => flattenedDecryptSync(throwingGetterFlat, secret32)).toThrow(
      RangeError,
    );

    // Header without alg property exercises Object.keys !includes("alg") branch
    const noAlgInHeader = new FlattenedEncrypt(plaintext)
      .setProtectedHeader({ alg: "dir", enc: "A256GCM" })
      .setUnprotectedHeader({ kid: "only-kid" })
      .encryptSync(secret32);
    expect(flattenedDecryptSync(noAlgInHeader, secret32).plaintext).toEqual(
      plaintext,
    );

    // Promise returned from flattenedDecryptSync resolver throws TypeError
    expect(() =>
      flattenedDecryptSync(noAlgInHeader, (async () => secret32) as never),
    ).toThrow(
      "flattenedDecryptSync key resolver must not return a Promise; use flattenedDecrypt instead",
    );

    // GeneralEncrypt & generalDecrypt error rules
    expect(() => new GeneralEncrypt(plaintext).encryptSync()).toThrow(
      "at least one recipient must be added",
    );
    expect(() =>
      new GeneralEncrypt("bad" as never)
        .addRecipient(secret32)
        .setUnprotectedHeader({ alg: "dir", enc: "A256GCM" })
        .encryptSync(),
    ).toThrow("plaintext must be an instance of Uint8Array");

    const rec = new GeneralEncrypt(plaintext)
      .setProtectedHeader({ enc: "A128GCM" })
      .setSharedUnprotectedHeader({ cty: "a" })
      .addRecipient(secret16)
      .setUnprotectedHeader({ alg: "A128KW" })
      .setKeyManagementParameters({});
    expect(() => rec.setUnprotectedHeader({ alg: "A128KW" })).toThrow(
      "setUnprotectedHeader can only be called once",
    );
    expect(() => rec.setKeyManagementParameters({})).toThrow(
      "setKeyManagementParameters can only be called once",
    );
    expect(() => rec.done().setProtectedHeader({ enc: "A128GCM" })).toThrow(
      "setProtectedHeader can only be called once",
    );
    expect(() => rec.done().setSharedUnprotectedHeader({})).toThrow(
      "setSharedUnprotectedHeader can only be called once",
    );

    // Multi-recipient direct mode forbidden on encrypt & decrypt
    expect(() =>
      new GeneralEncrypt(plaintext)
        .setProtectedHeader({ enc: "A256GCM" })
        .addRecipient(secret32)
        .setUnprotectedHeader({ alg: "dir" })
        .addRecipient(rsa.publicKey)
        .setUnprotectedHeader({ alg: "RSA-OAEP-256" })
        .encryptSync(),
    ).toThrow('"dir" alg may only have a single recipient');

    // Mismatched enc across recipients
    expect(() =>
      new GeneralEncrypt(plaintext)
        .addRecipient(secret16)
        .setUnprotectedHeader({ alg: "A128KW", enc: "A128GCM" })
        .addRecipient(secret16)
        .setUnprotectedHeader({ alg: "A128KW", enc: "A256GCM" })
        .encryptSync(),
    ).toThrow(
      'JWE "enc" (Encryption Algorithm) Header Parameter must be the same for all recipients',
    );

    // Recipient 2 parameter collision with protected header
    expect(() =>
      new GeneralEncrypt(plaintext)
        .setProtectedHeader({ enc: "A128GCM", iv: "collision" })
        .addRecipient(secret16)
        .setUnprotectedHeader({ alg: "A128KW" })
        .addRecipient(secret16)
        .setUnprotectedHeader({ alg: "A128GCMKW" })
        .encryptSync(),
    ).toThrow(
      "JWE Protected, JWE Shared Unprotected and JWE Per-Recipient Header Parameter names must be disjoint",
    );

    // generalDecrypt / generalDecryptSync validation & failure collapsing
    expect(() => generalDecryptSync(null as never, secret16)).toThrow(
      "General JWE must be an object",
    );
    expect(() =>
      generalDecryptSync({ recipients: "bad" } as never, secret16),
    ).toThrow("JWE Recipients missing or incorrect type");
    expect(() =>
      generalDecryptSync({ recipients: [null] } as never, secret16),
    ).toThrow("JWE Recipients missing or incorrect type");
    expect(() =>
      generalDecryptSync({ recipients: [] } as never, secret16),
    ).toThrow("JWE Recipients has no members");
    // Shared member fault in General JWE collapses to JWEDecryptionFailed per jose
    expect(() =>
      generalDecryptSync(
        { ciphertext: 123, recipients: [{}] } as never,
        secret16,
      ),
    ).toThrow(errors.JWEDecryptionFailed);

    const validTwoRecipient = new GeneralEncrypt(plaintext)
      .setProtectedHeader({ enc: "A128GCM" })
      .addRecipient(rsa.publicKey)
      .setUnprotectedHeader({ alg: "RSA-OAEP-256" })
      .addRecipient(secret16)
      .setUnprotectedHeader({ alg: "A128KW" })
      .encryptSync();

    // Multi-recipient with direct alg in recipients rejected on decrypt
    expect(() =>
      generalDecryptSync(
        {
          ...validTwoRecipient,
          recipients: [
            { header: { alg: "dir" } },
            validTwoRecipient.recipients[1],
          ],
        },
        secret16,
      ),
    ).toThrow('"dir" alg may only have a single recipient');

    // Throwing recipient getter is skipped so later valid recipient still decrypts!
    const throwingFirstRecipient: GeneralJWE = {
      ...validTwoRecipient,
      recipients: [
        {
          get header(): never {
            throw new Error("corrupt recipient getter");
          },
        },
        { header: { alg: 123 as never } },
        validTwoRecipient.recipients[1],
      ],
    };
    expect(
      generalDecryptSync(throwingFirstRecipient, secret16).plaintext,
    ).toEqual(plaintext);
    expect(
      (await generalDecrypt(throwingFirstRecipient, secret16)).plaintext,
    ).toEqual(plaintext);

    // Wrong key across all recipients collapses to JWEDecryptionFailed
    expect(() => generalDecryptSync(validTwoRecipient, secret32)).toThrow(
      errors.JWEDecryptionFailed,
    );
    await expect(generalDecrypt(validTwoRecipient, secret32)).rejects.toThrow(
      errors.JWEDecryptionFailed,
    );

    // Promise returned from generalDecryptSync resolver surfaces TypeError
    expect(() =>
      generalDecryptSync(validTwoRecipient, (async () => secret16) as never),
    ).toThrow(
      "generalDecryptSync key resolver must not return a Promise; use generalDecrypt instead",
    );
  });
});
