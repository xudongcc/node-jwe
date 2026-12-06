import { encodeBase64url, randomBytesSync } from "../../lib/buffer-utils.js";
import {
  isCekTransport,
  type JweAlgorithmDescriptor,
  type JweCekTransportDescriptor,
  unsupportedJweAlgorithm,
} from "../../lib/jwe-algorithms.js";
import {
  checkDisjoint,
  type CheckedEncryptHeaders,
  checkEncryptHeaders,
  type EncryptInput,
  encryptJwe,
  encryptJweSync,
} from "../../lib/jwe-encrypt.js";
import {
  isNonExtractableCryptoKey,
  prepareKey,
  prepareKeySync,
} from "../../lib/key.js";
import {
  encryptKeyManagementAsync,
  encryptKeyManagementSync,
} from "../../lib/key-management.js";
import { assertNotSet, assertUint8Array } from "../../lib/validate.js";
import type {
  CritOption,
  GeneralJWE,
  JWEHeaderParameters,
  JWEKeyManagementHeaderParameters,
  KeyInput,
} from "../../types.js";
import { JWEInvalid } from "../../util/errors.js";

/**
 * Configures an individual recipient on a `GeneralEncrypt` builder.
 */
export interface Recipient {
  /**
   * Sets the JWE Per-Recipient Unprotected Header. May only be called once per recipient.
   * @param unprotectedHeader - JWE Per-Recipient Unprotected Header parameters.
   * @returns This `Recipient` configurator.
   */
  setUnprotectedHeader(unprotectedHeader: JWEHeaderParameters): Recipient;

  /**
   * Sets key management parameters (`apu`, `apv`, `p2c`, `p2s`, `iv`, `epk`) for this recipient.
   * @param parameters - Key management input parameters.
   * @returns This `Recipient` configurator.
   */
  setKeyManagementParameters(
    parameters: JWEKeyManagementHeaderParameters,
  ): Recipient;

  /**
   * Adds another recipient to the enclosing `GeneralEncrypt` builder.
   * @param key - Public key or secret for the new recipient.
   * @param options - Optional `"crit"` options for the new recipient.
   * @returns Configurator for the newly added recipient.
   */
  addRecipient(key: KeyInput, options?: CritOption): Recipient;

  /**
   * Synchronously encrypts the enclosing `GeneralEncrypt` payload for all configured recipients.
   * @returns Serialized `GeneralJWE` object.
   */
  encryptSync(): GeneralJWE;

  /**
   * Asynchronously encrypts the enclosing `GeneralEncrypt` payload for all configured recipients.
   * @returns Resolved serialized `GeneralJWE` object.
   */
  encrypt(): Promise<GeneralJWE>;

  /**
   * Returns the enclosing `GeneralEncrypt` builder instance.
   * @returns Enclosing `GeneralEncrypt` builder.
   */
  done(): GeneralEncrypt;
}

interface RecipientState {
  unprotectedHeader: JWEHeaderParameters | undefined;
  keyManagementParameters: JWEKeyManagementHeaderParameters | undefined;
  key: KeyInput;
  crit: Record<string, boolean> | undefined;
}

class IndividualRecipient implements Recipient {
  readonly #parent: GeneralEncrypt;
  readonly state: RecipientState;

  constructor(
    parent: GeneralEncrypt,
    key: KeyInput,
    crit: Record<string, boolean> | undefined,
  ) {
    this.#parent = parent;
    this.state = {
      unprotectedHeader: undefined,
      keyManagementParameters: undefined,
      key,
      crit,
    };
  }

  setUnprotectedHeader(unprotectedHeader: JWEHeaderParameters): this {
    assertNotSet(this.state.unprotectedHeader, "setUnprotectedHeader");
    this.state.unprotectedHeader = unprotectedHeader;
    return this;
  }

  setKeyManagementParameters(
    parameters: JWEKeyManagementHeaderParameters,
  ): this {
    assertNotSet(
      this.state.keyManagementParameters,
      "setKeyManagementParameters",
    );
    this.state.keyManagementParameters = parameters;
    return this;
  }

  addRecipient(key: KeyInput, options?: CritOption): Recipient {
    return this.#parent.addRecipient(key, options);
  }

  encryptSync(): GeneralJWE {
    return this.#parent.encryptSync();
  }

  async encrypt(): Promise<GeneralJWE> {
    return await this.#parent.encrypt();
  }

  done(): GeneralEncrypt {
    return this.#parent;
  }
}

type ValidatedRecipientHeaders = CheckedEncryptHeaders & {
  algEntry: JweAlgorithmDescriptor;
};

type PreparedRecipientEntry = [
  input: EncryptInput,
  headers: ValidatedRecipientHeaders,
  key: KeyInput,
];

/**
 * Builds and encrypts RFC 7516 Section 7.2.1 General JWE JSON Serialization tokens across one or more recipients.
 */
export class GeneralEncrypt {
  readonly #plaintext: Uint8Array;
  readonly #recipients: IndividualRecipient[] = [];
  #protectedHeader: JWEHeaderParameters | undefined;
  #sharedUnprotectedHeader: JWEHeaderParameters | undefined;
  #aad: Uint8Array | undefined;

  /**
   * Creates a new `GeneralEncrypt` builder for the given binary plaintext.
   * @param plaintext - Binary representation of the plaintext to encrypt.
   */
  constructor(plaintext: Uint8Array) {
    this.#plaintext = plaintext;
  }

  /**
   * Adds a recipient and returns its `Recipient` configurator.
   * @param key - Public key or secret for the recipient.
   * @param options - Optional `"crit"` options for this recipient.
   * @returns `Recipient` configurator for the added recipient.
   */
  addRecipient(key: KeyInput, options?: CritOption): Recipient {
    const recipient = new IndividualRecipient(this, key, options?.crit);
    this.#recipients.push(recipient);
    return recipient;
  }

  /**
   * Sets the JWE Protected Header shared across all recipients. May only be called once.
   * @param protectedHeader - JWE Protected Header parameters.
   * @returns This `GeneralEncrypt` builder.
   */
  setProtectedHeader(protectedHeader: JWEHeaderParameters): this {
    assertNotSet(this.#protectedHeader, "setProtectedHeader");
    this.#protectedHeader = protectedHeader;
    return this;
  }

  /**
   * Sets the JWE Shared Unprotected Header across all recipients. May only be called once.
   * @param sharedUnprotectedHeader - JWE Shared Unprotected Header parameters.
   * @returns This `GeneralEncrypt` builder.
   */
  setSharedUnprotectedHeader(
    sharedUnprotectedHeader: JWEHeaderParameters,
  ): this {
    assertNotSet(this.#sharedUnprotectedHeader, "setSharedUnprotectedHeader");
    this.#sharedUnprotectedHeader = sharedUnprotectedHeader;
    return this;
  }

  /**
   * Sets Additional Authenticated Data (JWE AAD), which is integrity protected without being encrypted.
   * @param aad - Binary Additional Authenticated Data.
   * @returns This `GeneralEncrypt` builder.
   */
  setAdditionalAuthenticatedData(aad: Uint8Array): this {
    this.#aad = aad;
    return this;
  }

  /**
   * Validates all recipients, shared headers, and multi-recipient CEK transport invariants prior to encryption.
   * @returns Validated recipient entries and optional shared CEK.
   */
  #prepareRecipients(): {
    recipients: PreparedRecipientEntry[];
    cek: Uint8Array | undefined;
  } {
    if (this.#recipients.length === 0) {
      throw new JWEInvalid("at least one recipient must be added");
    }
    assertUint8Array(this.#plaintext, "plaintext");

    const multiple = this.#recipients.length > 1;
    let enc: string | undefined;
    let protectedHeader = this.#protectedHeader;
    let sharedUnprotectedHeader = this.#sharedUnprotectedHeader;
    const pendingRecipients: [
      input: EncryptInput,
      headers: CheckedEncryptHeaders,
      key: KeyInput,
    ][] = [];

    for (const recipient of this.#recipients) {
      const { unprotectedHeader, keyManagementParameters, key, crit } =
        recipient.state;
      const input: EncryptInput = {
        plaintext: this.#plaintext,
        protectedHeader,
        unprotectedHeader,
        sharedUnprotectedHeader,
        aad: this.#aad,
        keyManagementParameters,
        crit,
        unprotectedParameters: multiple,
      };
      const headers = checkEncryptHeaders(
        input,
        undefined,
        pendingRecipients.length > 0,
      );
      if (pendingRecipients.length === 0) {
        protectedHeader = input.protectedHeader;
        sharedUnprotectedHeader = input.sharedUnprotectedHeader;
      }
      pendingRecipients.push([input, headers, key]);

      const { alg, enc: recipientEnc } = headers.joseHeader;
      if (multiple && headers.algEntry && !isCekTransport(headers.algEntry)) {
        throw new JWEInvalid(`"${alg}" alg may only have a single recipient`);
      }

      if (!enc) {
        enc = recipientEnc;
      } else if (enc !== recipientEnc) {
        throw new JWEInvalid(
          'JWE "enc" (Encryption Algorithm) Header Parameter must be the same for all recipients',
        );
      }
    }

    const recipients: PreparedRecipientEntry[] = pendingRecipients.map(
      ([input, headers, key]) => [
        input,
        {
          ...headers,
          algEntry: headers.algEntry ?? unsupportedJweAlgorithm(),
        },
        key,
      ],
    );

    const [, firstHeaders] = recipients[0];
    const cek = multiple
      ? randomBytesSync(firstHeaders.encEntry.cekBits >> 3)
      : undefined;
    recipients[0][0].cek = cek;

    return { recipients, cek };
  }

  /**
   * Formats an additional recipient's wrapped key and merged per-recipient header into `jwe.recipients`.
   * @param jwe - Target `GeneralJWE` object.
   * @param input - Recipient `EncryptInput` state.
   * @param encryptedKey - Wrapped CEK bytes produced by key management.
   * @param parameters - Optional key management header parameters (`epk`, `p2c`, `p2s`, `iv`, `tag`).
   */
  #appendRecipient(
    jwe: GeneralJWE,
    input: EncryptInput,
    encryptedKey: Uint8Array,
    parameters: JWEHeaderParameters | undefined,
  ): void {
    const target: GeneralJWE["recipients"][number] = {
      encrypted_key: encodeBase64url(encryptedKey),
    };
    if (input.unprotectedHeader || parameters) {
      const header: JWEHeaderParameters = {
        ...input.unprotectedHeader,
        ...parameters,
      };
      if (parameters) {
        checkDisjoint(
          input.protectedHeader,
          header,
          input.sharedUnprotectedHeader,
        );
      }
      target.header = header;
    }
    jwe.recipients.push(target);
  }

  /**
   * Synchronously encrypts the payload for all recipients and returns the `GeneralJWE` object.
   * @returns Serialized `GeneralJWE` object.
   */
  encryptSync(): GeneralJWE {
    const { recipients, cek } = this.#prepareRecipients();
    const [firstInput, firstHeaders, firstKey] = recipients[0];
    const { encrypted_key, header, ...shared } = encryptJweSync(
      firstInput,
      firstHeaders,
      firstKey,
    );

    const jwe: GeneralJWE = {
      ...shared,
      recipients: [{}],
    };
    if (encrypted_key) {
      jwe.recipients[0].encrypted_key = encrypted_key;
    }
    if (header) {
      jwe.recipients[0].header = header;
    }

    for (let i = 1; i < recipients.length; i++) {
      const [input, headers, key] = recipients[i];
      const transportEntry = headers.algEntry as JweCekTransportDescriptor;
      const prepared = prepareKeySync(transportEntry, key, "encrypt");
      const [, encryptedKey, parameters] = encryptKeyManagementSync(
        transportEntry,
        headers.encEntry,
        prepared.runtime,
        headers.joseHeader,
        cek,
        input.keyManagementParameters,
      );
      this.#appendRecipient(jwe, input, encryptedKey, parameters);
    }

    return jwe;
  }

  /**
   * Asynchronously encrypts the payload for all recipients and resolves to the `GeneralJWE` object.
   * @returns Resolved serialized `GeneralJWE` object.
   */
  async encrypt(): Promise<GeneralJWE> {
    if (
      this.#recipients.every(
        ({ state }) =>
          !isNonExtractableCryptoKey(state.key) &&
          !isNonExtractableCryptoKey(state.keyManagementParameters?.epk),
      )
    ) {
      return this.encryptSync();
    }

    const { recipients, cek } = this.#prepareRecipients();
    const [firstInput, firstHeaders, firstKey] = recipients[0];
    const { encrypted_key, header, ...shared } = await encryptJwe(
      firstInput,
      firstHeaders,
      firstKey,
    );

    const jwe: GeneralJWE = {
      ...shared,
      recipients: [{}],
    };
    if (encrypted_key) {
      jwe.recipients[0].encrypted_key = encrypted_key;
    }
    if (header) {
      jwe.recipients[0].header = header;
    }

    for (let i = 1; i < recipients.length; i++) {
      const [input, headers, key] = recipients[i];
      const transportEntry = headers.algEntry as JweCekTransportDescriptor;
      const prepared = prepareKey(transportEntry, key, "encrypt");
      const [, encryptedKey, parameters] = await encryptKeyManagementAsync(
        transportEntry,
        headers.encEntry,
        prepared.runtime,
        headers.joseHeader,
        cek,
        input.keyManagementParameters,
      );
      this.#appendRecipient(jwe, input, encryptedKey, parameters);
    }

    return jwe;
  }
}
