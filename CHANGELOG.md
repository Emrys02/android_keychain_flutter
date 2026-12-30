## 2.0.0

Renamed from `android_keychain_flutter` to `device_keys`, with iOS support and a new API.

**Migrate**

* Depend on `device_keys` and import `package:device_keys/device_keys.dart`.
* `AndroidKeychainFlutter.generateKeyPairWithAttestation(nonce)` is now `DeviceKeys().generateSigningKey(alias, challenge: nonce)`. It returns a `DeviceKey`, and `certificateChain` holds DER bytes instead of base64.
* You choose the alias. Keys made by version 1 are not found: create new ones.
* Generating a key no longer deletes the existing one. Pass `replaceExisting: true` for that.
* A device without secure hardware is refused. Pass `allowSoftware: true` for emulators.

**Added**

* iOS, using the Secure Enclave and App Attest.
* Signing, key agreement with `DeviceEnvelope`, and `SecureStore`.
* Biometric or screen lock approval for every use of a key.
* `support()` reports how far the device supports each feature.

**Fixed (Android)**

* Crash below Android 9 from calling StrongBox methods that do not exist there.
* Key generation blocked the main thread.
* Any failure was mistaken for a missing StrongBox and retried without it.
* Removed the outdated BouncyCastle dependency, which was only used for logging.

## 1.0.0

* Initial release of the `android_keychain_flutter` plugin.
* Provides functionality to generate hardware-attested ECDSA key pairs on Android.
* Supports StrongBox and falls back to the standard hardware-backed keystore.
