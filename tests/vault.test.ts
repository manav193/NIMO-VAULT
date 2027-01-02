import test from "node:test";
import assert from "node:assert/strict";
import { Vault, encryptText, decryptText } from "../src/vault";

test("Vault stores, retrieves, lists, and deletes keys", () => {
  const vault = new Vault();
  vault.set("beta", "2");
  vault.set("alpha", "1");

  assert.equal(vault.has("alpha"), true);
  assert.equal(vault.get("alpha"), "1");
  assert.deepEqual(vault.listKeys(), ["alpha", "beta"]);

  assert.equal(vault.delete("alpha"), true);
  assert.equal(vault.has("alpha"), false);
  assert.equal(vault.get("alpha"), undefined);
});

test("Vault rejects empty keys", () => {
  const vault = new Vault();
  assert.throws(() => vault.set("   ", "value"), /non-empty/);
});

test("Vault exportEncrypted and importEncrypted round-trip", () => {
  const vault = new Vault();
  vault.set("service_url", "https://example.internal");
  vault.set("project", "nimo");

  const passphrase = "test-passphrase-only";
  const encrypted = vault.exportEncrypted(passphrase);
  const restored = Vault.importEncrypted(encrypted, passphrase);

  assert.deepEqual(restored.listKeys(), ["project", "service_url"]);
  assert.equal(restored.get("service_url"), "https://example.internal");
  assert.equal(restored.get("project"), "nimo");
});

test("Vault importEncrypted fails with wrong passphrase", () => {
  const vault = new Vault();
  vault.set("item", "secret-data");
  const encrypted = vault.exportEncrypted("correct-passphrase");

  assert.throws(() => {
    Vault.importEncrypted(encrypted, "wrong-passphrase");
  });
});

test("encryptText and decryptText round-trip and require a passphrase", () => {
  const encrypted = encryptText("hello vault", "passphrase");
  assert.equal(decryptText(encrypted, "passphrase"), "hello vault");

  assert.throws(() => encryptText("hello", ""), /Passphrase is required/);
  assert.throws(() => decryptText(encrypted, ""), /Passphrase is required/);
});

test("decryptText rejects malformed payloads and invalid parameter lengths", () => {
  assert.throws(() => decryptText("null", "passphrase"), /expected a JSON object/);
  assert.throws(() => decryptText("[]", "passphrase"), /expected a JSON object/);
  assert.throws(
    () => decryptText(JSON.stringify({ v: 2 }), "passphrase"),
    /Unsupported vault payload version/
  );
  assert.throws(
    () => decryptText(JSON.stringify({ v: 1, salt: "aa" }), "passphrase"),
    /missing or malformed fields/
  );

  const valid = JSON.parse(encryptText("secret", "passphrase")) as {
    v: number;
    salt: string;
    iv: string;
    tag: string;
    data: string;
  };
  const truncatedTag = Buffer.from(valid.tag, "base64").subarray(0, 4).toString("base64");
  assert.throws(
    () => decryptText(JSON.stringify({ ...valid, tag: truncatedTag }), "passphrase"),
    /unexpected cryptographic parameter length/
  );
});

test("Vault.importEncrypted rejects non-object payloads and non-string values", () => {
  const passphrase = "test-passphrase-only";

  const arrayPayload = encryptText(JSON.stringify(["a", "b"]), passphrase);
  assert.throws(
    () => Vault.importEncrypted(arrayPayload, passphrase),
    /expected a key-value object/
  );

  const nonStringValuePayload = encryptText(JSON.stringify({ count: 42 }), passphrase);
  assert.throws(
    () => Vault.importEncrypted(nonStringValuePayload, passphrase),
    /value must be a string/
  );
});
