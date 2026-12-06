// A deliberate, consented copy of this device's identity key material, and its restoration. The backup is a JSON file the person saves themselves: it holds the private key as a standard JWK, so anything that reads ES256 JWKs can use it, and it is never logged or shown on screen. Restoring replaces the stored identity, and takes effect the next time the console loads.

import { cdeDecodeOptions, cdeEncodeOptions, decode, encode } from "cbor2";
import { bytesToHex, deviceIdToHex } from "wire-mesh-core/domain/device-id";
import type { KeyValueStorage } from "wire-mesh-core/ports/storage";
import {
  DEFAULT_IDENTITY_STORAGE_KEY,
  deriveDeviceId,
  identityFromStoredEnvelope,
  isStoredIdentityEnvelope,
} from "./web-crypto-identity.js";

export const IDENTITY_BACKUP_FORMAT = "wire-mesh-identity";
export const IDENTITY_BACKUP_VERSION = 1;
const ES256_NAME = "ES256";

export interface IdentityBackupOptions {
  storageKey?: string;
  format?: string;
}

export interface ParseIdentityBackupOptions {
  format?: string;
}

/** The contents of a backup file. */
export interface IdentityBackup {
  format: string;
  version: typeof IDENTITY_BACKUP_VERSION;
  alg: typeof ES256_NAME;
  /** Hex device-id this key derives, so a person can tell which identity a file holds without opening it. */
  deviceId: string;
  /** Hex of the raw (uncompressed point) P-256 public key. */
  publicKey: string;
  /** The private key. Whoever holds it can act as this device. */
  privateJwk: JsonWebKey;
}

export interface IdentityBackupService {
  /**
   * The backup of the stored identity.
   * @throws Error when no identity is stored, or the stored one is malformed.
   */
  export: () => Promise<IdentityBackup>;
  /** Replaces the stored identity with the backup's, which applies the next time the console loads. */
  restore: (backup: Readonly<IdentityBackup>) => Promise<void>;
}

const HEX_RADIX = 16;
const HEX_DIGITS_PER_BYTE = 2;
const UNCOMPRESSED_POINT_PREFIX = 4;

function bytesFromHex(hex: string): Uint8Array<ArrayBuffer> {
  const bytes = new Uint8Array(hex.length / HEX_DIGITS_PER_BYTE);
  for (let index = 0; index < bytes.length; index++) {
    bytes[index] = Number.parseInt(
      hex.slice(index * HEX_DIGITS_PER_BYTE, (index + 1) * HEX_DIGITS_PER_BYTE),
      HEX_RADIX,
    );
  }

  return bytes;
}

function fromBase64Url(text: string): Uint8Array<ArrayBuffer> {
  try {
    const binary = atob(text.replace(/-/g, "+").replace(/_/g, "/"));

    return Uint8Array.from(binary, (char) => char.charCodeAt(0));
  } catch {
    throw new Error("the backup's key is not valid base64url");
  }
}

/** A P-256 private key reduced to the five members that define it. Anything else a file carries (`key_ops`, `alg`, `ext`, unknown members) is dropped, so a hand-edited file cannot change how the key is imported once it is stored. */
interface PrivateP256Jwk {
  kty: "EC";
  crv: "P-256";
  x: string;
  y: string;
  d: string;
}

/** Reads the defining members of a P-256 private JWK out of an untrusted record. */
function privateP256From(
  jwk: Readonly<Record<string, unknown>>,
): PrivateP256Jwk {
  const { kty, crv, x, y, d } = jwk;
  if (
    kty !== "EC" ||
    crv !== "P-256" ||
    typeof x !== "string" ||
    typeof y !== "string" ||
    typeof d !== "string"
  ) {
    throw new Error("the backup does not hold a P-256 private key");
  }

  return { kty, crv, x, y, d };
}

/** The raw uncompressed public point a P-256 private JWK carries in its x and y. */
function publicPointOf(jwk: Readonly<PrivateP256Jwk>): Uint8Array<ArrayBuffer> {
  return Uint8Array.from([
    UNCOMPRESSED_POINT_PREFIX,
    ...fromBase64Url(jwk.x),
    ...fromBase64Url(jwk.y),
  ]);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** What the private key must sign and its public key verify for a backup to count as holding a matching pair. */
const KEY_PAIR_PROBE = new TextEncoder().encode(
  "wire-mesh console identity backup key-pair check",
);

/** Loads the backup's key the way the console does at startup, then proves by a signature that the private scalar belongs to the public key the backup names. */
async function assertKeyPair(
  privateJwk: Readonly<PrivateP256Jwk>,
  publicKeyRaw: Uint8Array<ArrayBuffer>,
): Promise<void> {
  let loaded;
  try {
    loaded = await identityFromStoredEnvelope({ privateJwk, publicKeyRaw });
  } catch (error) {
    throw new Error(
      `the backup's private key cannot be loaded: ${error instanceof Error ? error.message : String(error)}`,
      { cause: error },
    );
  }
  const signature = await loaded.sign(KEY_PAIR_PROBE);
  if (!(await loaded.verify(loaded.identityKey, KEY_PAIR_PROBE, signature))) {
    throw new Error(
      "the private key does not belong to the backup's public key",
    );
  }
}

/**
 * Reads and checks the text of a backup file, including that its private key really is the one its public key and device-id name.
 * @throws Error describing what is wrong with the file.
 */
export async function parseIdentityBackup(
  text: string,
  options?: Readonly<ParseIdentityBackupOptions>,
): Promise<IdentityBackup> {
  const expectedFormat = options?.format ?? IDENTITY_BACKUP_FORMAT;
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new Error("the file is not JSON");
  }
  if (
    !isRecord(parsed) ||
    parsed.format !== expectedFormat ||
    parsed.version !== IDENTITY_BACKUP_VERSION ||
    parsed.alg !== ES256_NAME ||
    typeof parsed.deviceId !== "string" ||
    typeof parsed.publicKey !== "string" ||
    !isRecord(parsed.privateJwk)
  ) {
    throw new Error(
      expectedFormat === IDENTITY_BACKUP_FORMAT
        ? "the file is not a wire-mesh identity backup"
        : `the file is not a ${expectedFormat} identity backup`,
    );
  }
  const privateJwk = privateP256From(parsed.privateJwk);
  const point = publicPointOf(privateJwk);
  if (bytesToHex(point) !== parsed.publicKey) {
    throw new Error("the private key does not match the backup's public key");
  }
  if (deviceIdToHex(await deriveDeviceId(point)) !== parsed.deviceId) {
    throw new Error("the backup's device-id does not match its public key");
  }
  await assertKeyPair(privateJwk, point);

  return {
    format: expectedFormat,
    version: IDENTITY_BACKUP_VERSION,
    alg: ES256_NAME,
    deviceId: parsed.deviceId,
    publicKey: parsed.publicKey,
    privateJwk,
  };
}

export function createIdentityBackupService(
  storage: Readonly<KeyValueStorage>,
  options?: Readonly<IdentityBackupOptions>,
): IdentityBackupService {
  const storageKey = options?.storageKey ?? DEFAULT_IDENTITY_STORAGE_KEY;
  const format = options?.format ?? IDENTITY_BACKUP_FORMAT;

  return {
    async export() {
      const stored = await storage.get(storageKey);
      if (stored === undefined) {
        throw new Error("no identity is stored on this device");
      }
      const envelope: unknown = decode(stored, cdeDecodeOptions);
      if (!isStoredIdentityEnvelope(envelope)) {
        throw new Error("stored identity envelope is malformed");
      }

      return {
        format,
        version: IDENTITY_BACKUP_VERSION,
        alg: ES256_NAME,
        deviceId: deviceIdToHex(await deriveDeviceId(envelope.publicKeyRaw)),
        publicKey: bytesToHex(envelope.publicKeyRaw),
        privateJwk: envelope.privateJwk,
      };
    },
    async restore(backup) {
      await storage.set(
        storageKey,
        new Uint8Array(
          encode(
            {
              privateJwk: backup.privateJwk,
              publicKeyRaw: bytesFromHex(backup.publicKey),
            },
            cdeEncodeOptions,
          ),
        ),
      );
    },
  };
}
