# NIMO-VAULT

A minimal, zero-runtime-dependency encrypted key-value vault library and CLI written in TypeScript and Node.js.

## Tech Stack

- **Language:** TypeScript
- **Runtime:** Node.js (v22+)
- **Encryption:** Node.js `node:crypto` (AES-256-GCM with `scrypt` key derivation)
- **Testing:** Node.js built-in test runner (`node:test`)

## Project Structure

```text
NIMO-VAULT/
├── src/
│   ├── index.ts        # Package entry point & CLI demo
│   └── vault.ts        # Vault class and AES-256-GCM encryption helpers
├── tests/
│   └── vault.test.ts   # Unit tests
├── package.json
├── tsconfig.json
└── .gitignore
```

## Setup

```bash
npm install
```

## Build & Run

```bash
# Type-check and compile TypeScript to dist/
npm run build

# Run the entry point
npm start
```

## Test

```bash
npm test
```
