# NIMO-VAULT

A minimal, zero-runtime-dependency in-memory encrypted key-value vault library written in TypeScript and Node.js.

It provides a `Vault` class for storing string key-value pairs and exporting/importing them as encrypted JSON payloads, along with `encryptText` and `decryptText` helpers using Node.js `node:crypto` (AES-256-GCM with `scrypt` key derivation).

## Tech Stack

- **Language:** TypeScript
- **Runtime:** Node.js (v22+)
- **Encryption:** Node.js `node:crypto` (AES-256-GCM with 128-bit auth tags and `scrypt` key derivation)
- **Testing:** Node.js built-in test runner (`node:test`)

## Project Structure

```text
NIMO-VAULT/
├── src/
│   ├── index.ts        # Library exports & demo entry point
│   └── vault.ts        # Vault class and AES-256-GCM encryption helpers
├── tests/
│   └── vault.test.ts   # Unit tests
├── package.json
├── package-lock.json
├── tsconfig.json
└── .gitignore
```

## Setup

```bash
npm install
```

## Scripts

```bash
# Type-check without emitting files
npm run typecheck

# Compile TypeScript to dist/
npm run build

# Run the demo entry point (requires build first)
npm start

# Build and run unit tests
npm test
```

## Library Usage

```ts
import { Vault, encryptText, decryptText } from "nimo-vault";

const vault = new Vault();
vault.set("service_url", "https://example.internal");
vault.set("project", "nimo");

const encrypted = vault.exportEncrypted("your-passphrase");
const restored = Vault.importEncrypted(encrypted, "your-passphrase");
console.log(restored.get("service_url")); // "https://example.internal"

// Direct text encryption / decryption
const ciphertext = encryptText("hello", "your-passphrase");
const plaintext = decryptText(ciphertext, "your-passphrase");
```
