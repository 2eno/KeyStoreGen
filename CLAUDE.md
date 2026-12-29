# KeyStoreGen

Android app (Kotlin, Compose) that creates an app signing key on the phone (like
`keytool -genkeypair`) or imports one, and gets it into GitHub Actions secrets,
Bitwarden or files. **Security-critical**: it handles key material and passwords.

## Build and test
Always run Gradle with `--no-daemon` and `ANDROID_HOME` set.
- Tests: `./gradlew test` (CI runs `./gradlew testDebugUnitTest assembleRelease`)
- Debug build: `./gradlew assembleDebug`
- JDK 17+, compileSdk 36, minSdk 29. JVM unit tests only, no instrumented tests.

## Structure (`app/src/main/java/io/github/keystoregen/`)
- `KeystoreGenerator.kt`, `Der.kt`: key pair, self-signed certificate, PKCS#12
- `BitwardenExport.kt`, `SecretNames.kt`: Bitwarden JSON export, CI secret names
- `github/`: device-flow login, REST calls, `SealedBox` (libsodium format), `TokenStore`
- `bitwarden/`: login, key derivation, encrypted upload to the vault
- `importing/`: import of JKS, PKCS#12, Bitwarden export, base64
- `ui/`: Compose screens; `MainActivity.kt` and `*ViewModel.kt` hold state
- `app/src/test/`: JVM unit tests (`FakeHttpServer` for network tests)
- `.github/workflows/build.yml`: test, signed release and nightly build

## Hard rules
- Never change without explicit approval: signing config in `app/build.gradle.kts`,
  `.github/workflows/`, `AndroidManifest.xml` (only `INTERNET`, `allowBackup=false`).
- Never commit keystores, `signing.properties`, `keystore.txt`, tokens or passwords.
  Tests use freshly generated throwaway keys only.
- Crypto, logging and data egress: see `.claude/rules/crypto-security.md`.
- New dependencies need a reason; versions live in `gradle/libs.versions.toml`.
- Every change to crypto, import or upload code needs a test.
- Never push to `main`; changes go through a PR.
