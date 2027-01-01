import test from "node:test";
import assert from "node:assert/strict";
import { Vault } from "../src/vault";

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
