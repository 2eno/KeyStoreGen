---
paths:
  - "app/src/main/java/**/*.kt"
---
# Cryptography and key material
- Randomness only from `SecureRandom`; passwords via `KeystoreGenerator.randomPassword` (default 32 chars).
- No weaker parameters: generated keys are RSA 4096/3072/2048 or EC P-256 (`KeyType`), signatures
  SHA-256 or stronger, keystore PKCS#12. No MD5, no SHA-1 signatures (SHA-1 only as a displayed
  fingerprint), no DES/ECB, no RSA below 2048 bits.
- Never lower `BitwardenExport.KDF_ITERATIONS` (600000) or `MIN_PASSWORD_LENGTH` (12).
- `TokenStore`: AES-GCM with a non-exportable Android Keystore key. Never store the token in plain text.
- GitHub secrets are sent only encrypted via `SealedBox`, only after `DeviceAuth`
  (biometrics or screen lock) and only on user action.
- Nothing leaves the device without a user action: no automatic send, share or save.
  Network only to github.com, api.github.com and Bitwarden servers, always `https://`.
- No logging (`Log.*`, `println`, exception messages containing values) of passwords, keys,
  keystore bytes, base64, tokens or master passwords; not in UI error messages either.
- Clipboard: secrets only with `sensitive = true`. Keep `FLAG_SECURE` in `MainActivity`.
- Do not put secrets in SharedPreferences, files or intents. The Bitwarden session stays in memory.
- Zero key byte arrays after use where the code already does so.
