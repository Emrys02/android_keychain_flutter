# device_keys

P-256 keys for Flutter whose private half never leaves the phone's secure hardware: the Secure Enclave on iOS, the TEE or StrongBox on Android.

- **Sign** requests, so a server can tell this phone from any other
- **Open envelopes** that a server sealed for this phone only
- **Store** small secrets under a hardware key
- **Attest** the key (Android) or the app (iOS) to a server
- Optionally ask for **biometrics or the screen lock** on every use

Formerly `android_keychain_flutter`. See the [changelog](CHANGELOG.md) for how to migrate.

## Install

```yaml
dependencies:
  device_keys:
    git:
      url: https://github.com/Emrys02/android_keychain_flutter.git
      ref: <commit>
```

Needs Android 7 (API 24) or iOS 15. For biometrics on iOS, add `NSFaceIDUsageDescription` to `Info.plist`, or the app is terminated at the first prompt.

## Sign

```dart
final keys = DeviceKeys();

final key = await keys.generateSigningKey('session', challenge: challengeFromServer);
await sendToServer(key.publicKey, key.certificateChain);

final signature = await keys.sign('session', utf8.encode('message'));
```

The public key is a DER SubjectPublicKeyInfo and the signature is DER ECDSA over SHA-256, on both platforms. Most server libraries read them as they are.

An existing key is never overwritten unless you pass `replaceExisting: true`. On Android 11 and earlier a replacement that fails can lose the old key, so use a second alias if you cannot afford that.

## Ask what the device can do

```dart
switch (await keys.support(DeviceKeyFeature.biometricSigning)) {
  case FeatureSupport.supported:     // use it
  case FeatureSupport.softwareOnly:  // works, but without secure hardware
  case FeatureSupport.setupRequired: // ask the user to enrol a fingerprint or face
  case FeatureSupport.osTooOld:      // needs a newer Android version
  case FeatureSupport.unavailable:   // never on this device
}
```

A call for something the device cannot do throws a `DeviceKeysException` with code `unsupported` and the same `support` value.

| Feature | Android | iOS |
|---|---|---|
| `signing`, `secureStorage` | 7 (API 24) | 15 |
| `biometricSigning`, `biometricStorage` | 9 (API 28) | 15 |
| `credentialSigning`, `credentialStorage` | 11 (API 30) | 15 |
| `agreement` | 12 (API 31) | 15 |
| `biometricAgreement`, `credentialAgreement` | API 37 | 15 |
| `strongBox` | 9 (API 28), if the phone has the chip | no |
| `keyAttestation` | 7 (API 24) | no |
| `appAttestation` | no | 15, not on the simulator |

Emulators and simulators have no secure hardware. Pass `allowSoftware: true` to use them.

## Require approval

```dart
await keys.generateSigningKey('payments', protection: KeyProtection.biometric);

await keys.sign(
  'payments',
  transaction,
  prompt: PromptText(title: 'Approve payment', cancelLabel: 'Cancel'),
);
```

The hardware enforces this: without approval the key does not sign. `KeyProtection.biometric` keys stop working for good (`keyInvalidated`) when the user enrols a new fingerprint or face, so be ready to create a new one. iOS may report such a key as `hardwareUnavailable` or `decryptionFailed` instead: if a protected key keeps failing after a successful prompt, replace it.

## Open envelopes

```dart
final key = await keys.generateAgreementKey('inbox');
// A server seals data for key.publicKey. DeviceEnvelope.seal is the reference implementation.
final plaintext = await keys.decrypt('inbox', envelope);
```

The documentation of `DeviceEnvelope` specifies the format.

## Store values

```dart
final store = SecureStore();
await store.write('token', bytes);
final value = await store.read('token'); // null when there is none
```

With a protection, every read asks for approval. Android asks when writing too; iOS does not.

## Attestation

Attestation lets a **server** check where a key lives. The app cannot check it for itself, and receiving a certificate chain proves nothing until the server has verified it.

- **Android:** pass a `challenge` from your server. The server must verify `certificateChain` up to a Google root, the revocation list, the challenge, the security level, your package name and your signing certificate. See [Google's guide](https://developer.android.com/privacy-and-security/security-key-attestation).
- **iOS:** `attestApp` uses Apple's App Attest, which vouches for the app with a key of its own. To tie it to your key, make `clientDataHash` the SHA-256 of the challenge followed by `publicKey`. See [Apple's guide](https://developer.apple.com/documentation/devicecheck/validating-apps-that-connect-to-your-server).

## What it does not protect against

- Malware that controls an unlocked phone cannot copy a key, but it can use one that needs no approval.
- iOS keeps keys when the app is uninstalled. Replace or delete old keys after a fresh install.
- StrongBox is slow. For a key that signs every request, use `StrongBoxPolicy.never`: the key still lives in the TEE.

## Develop

```bash
dart run pigeon --input pigeon/messages.dart   # after changing the platform interface
flutter test
cd example
flutter test integration_test/device_keys_test.dart -d <device> | tee run.log
node ../tool/verify_vectors.mjs run.log        # checks the signatures without our own code
flutter test integration_test/prompts_test.dart -d <phone>   # approve each prompt by hand
```

## License

[MIT](LICENSE)
