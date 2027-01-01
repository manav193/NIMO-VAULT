export { Vault, encryptText, decryptText } from "./vault";

if (require.main === module) {
  const { Vault } = require("./vault") as typeof import("./vault");
  const vault = new Vault();
  vault.set("sample_key", "sample_value");
  console.log("NIMO-VAULT initialized. Keys:", vault.listKeys());
}
