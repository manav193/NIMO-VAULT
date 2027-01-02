import { Vault, encryptText, decryptText } from "./vault";

export { Vault, encryptText, decryptText };

if (require.main === module) {
  const vault = new Vault();
  vault.set("sample_key", "sample_value");
  console.log("NIMO-VAULT initialized. Keys:", vault.listKeys());
}
