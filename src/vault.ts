import crypto from "node:crypto";

const ALGORITHM = "aes-256-gcm";
const SALT_BYTES = 16;
const IV_BYTES = 12;
const KEY_BYTES = 32;

function deriveKey(passphrase: string, salt: Buffer): Buffer {
  return crypto.scryptSync(passphrase, salt, KEY_BYTES);
}

export function encryptText(plaintext: string, passphrase: string): string {
  const salt = crypto.randomBytes(SALT_BYTES);
  const iv = crypto.randomBytes(IV_BYTES);
  const key = deriveKey(passphrase, salt);

  const cipher = crypto.createCipheriv(ALGORITHM, key, iv);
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
  const parsed = JSON.parse(payload) as {
    v: number;
    salt: string;
    iv: string;
    tag: string;
    data: string;
  };

  if (parsed.v !== 1) {
    throw new Error(`Unsupported vault payload version: ${parsed.v}`);
  }

  const salt = Buffer.from(parsed.salt, "base64");
  const iv = Buffer.from(parsed.iv, "base64");
  const authTag = Buffer.from(parsed.tag, "base64");
  const data = Buffer.from(parsed.data, "base64");
  const key = deriveKey(passphrase, salt);

  const decipher = crypto.createDecipheriv(ALGORITHM, key, iv);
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
    const record = JSON.parse(decrypted) as Record<string, string>;
    const vault = new Vault();
    for (const [k, v] of Object.entries(record)) {
      vault.set(k, v);
    }
    return vault;
  }
}
