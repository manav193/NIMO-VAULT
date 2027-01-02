import crypto from "node:crypto";

const ALGORITHM = "aes-256-gcm";
const SALT_BYTES = 16;
const IV_BYTES = 12;
const KEY_BYTES = 32;
const AUTH_TAG_BYTES = 16;

interface EncryptedPayload {
  v: number;
  salt: string;
  iv: string;
  tag: string;
  data: string;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function deriveKey(passphrase: string, salt: Buffer): Buffer {
  return crypto.scryptSync(passphrase, salt, KEY_BYTES);
}

export function encryptText(plaintext: string, passphrase: string): string {
  if (!passphrase) {
    throw new Error("Passphrase is required to encrypt text");
  }

  const salt = crypto.randomBytes(SALT_BYTES);
  const iv = crypto.randomBytes(IV_BYTES);
  const key = deriveKey(passphrase, salt);

  const cipher = crypto.createCipheriv(ALGORITHM, key, iv, {
    authTagLength: AUTH_TAG_BYTES,
  });
  const encrypted = Buffer.concat([
    cipher.update(plaintext, "utf8"),
    cipher.final(),
  ]);
  const authTag = cipher.getAuthTag();

  return JSON.stringify({
    v: 1,
    salt: salt.toString("base64"),
    iv: iv.toString("base64"),
    tag: authTag.toString("base64"),
    data: encrypted.toString("base64"),
  });
}

export function decryptText(payload: string, passphrase: string): string {
  if (!passphrase) {
    throw new Error("Passphrase is required to decrypt text");
  }

  const parsed: unknown = JSON.parse(payload);
  if (!isPlainObject(parsed)) {
    throw new Error("Invalid vault payload: expected a JSON object");
  }

  const { v, salt: rawSalt, iv: rawIv, tag: rawTag, data: rawData } =
    parsed as Partial<EncryptedPayload>;

  if (v !== 1) {
    throw new Error(`Unsupported vault payload version: ${String(v)}`);
  }

  if (
    typeof rawSalt !== "string" ||
    typeof rawIv !== "string" ||
    typeof rawTag !== "string" ||
    typeof rawData !== "string"
  ) {
    throw new Error("Invalid vault payload: missing or malformed fields");
  }

  const salt = Buffer.from(rawSalt, "base64");
  const iv = Buffer.from(rawIv, "base64");
  const authTag = Buffer.from(rawTag, "base64");
  const data = Buffer.from(rawData, "base64");

  if (
    salt.length !== SALT_BYTES ||
    iv.length !== IV_BYTES ||
    authTag.length !== AUTH_TAG_BYTES
  ) {
    throw new Error("Invalid vault payload: unexpected cryptographic parameter length");
  }

  const key = deriveKey(passphrase, salt);

  const decipher = crypto.createDecipheriv(ALGORITHM, key, iv, {
    authTagLength: AUTH_TAG_BYTES,
  });
  decipher.setAuthTag(authTag);

  return Buffer.concat([decipher.update(data), decipher.final()]).toString(
    "utf8"
  );
}

export class Vault {
  private readonly entries = new Map<string, string>();

  set(key: string, value: string): void {
    if (!key.trim()) {
      throw new Error("Vault key must be a non-empty string");
    }
    this.entries.set(key, value);
  }

  get(key: string): string | undefined {
    return this.entries.get(key);
  }

  has(key: string): boolean {
    return this.entries.has(key);
  }

  delete(key: string): boolean {
    return this.entries.delete(key);
  }

  listKeys(): string[] {
    return Array.from(this.entries.keys()).sort();
  }

  exportEncrypted(passphrase: string): string {
    if (!passphrase) {
      throw new Error("Passphrase is required to export vault");
    }
    const serialized = JSON.stringify(Object.fromEntries(this.entries));
    return encryptText(serialized, passphrase);
  }

  static importEncrypted(payload: string, passphrase: string): Vault {
    if (!passphrase) {
      throw new Error("Passphrase is required to import vault");
    }
    const decrypted = decryptText(payload, passphrase);
    const parsed: unknown = JSON.parse(decrypted);
    if (!isPlainObject(parsed)) {
      throw new Error("Invalid vault data: expected a key-value object");
    }
    const vault = new Vault();
    for (const [k, v] of Object.entries(parsed)) {
      if (typeof v !== "string") {
        throw new Error(`Invalid vault entry for key "${k}": value must be a string`);
      }
      vault.set(k, v);
    }
    return vault;
  }
}
