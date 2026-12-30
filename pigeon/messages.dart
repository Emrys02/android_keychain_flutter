import 'package:pigeon/pigeon.dart';

// Regenerate with: dart run pigeon --input pigeon/messages.dart
@ConfigurePigeon(
  PigeonOptions(
    dartPackageName: 'device_keys',
    dartOut: 'lib/src/messages.g.dart',
    kotlinOut: 'android/src/main/kotlin/com/emrys/device_keys/Messages.g.kt',
    kotlinOptions: KotlinOptions(package: 'com.emrys.device_keys', errorClassName: 'DeviceKeysError'),
    swiftOut: 'ios/device_keys/Sources/device_keys/Messages.g.swift',
    swiftOptions: SwiftOptions(errorClassName: 'DeviceKeysError'),
  ),
)
/// Something a device may or may not be able to do. See [FeatureSupport].
enum DeviceKeyFeature {
  /// Signing without a prompt.
  signing,

  /// Signing that asks for a fingerprint or face every time.
  biometricSigning,

  /// Signing that asks for biometrics or the screen lock every time.
  credentialSigning,

  /// Opening envelopes without a prompt.
  agreement,

  /// Opening envelopes that asks for a fingerprint or face every time.
  biometricAgreement,

  /// Opening envelopes that asks for biometrics or the screen lock every time.
  credentialAgreement,

  /// Storing values without a prompt.
  secureStorage,

  /// Storing values that need a fingerprint or face to read.
  biometricStorage,

  /// Storing values that need biometrics or the screen lock to read.
  credentialStorage,

  /// Android StrongBox, a separate security chip.
  strongBox,

  /// Android Key Attestation: a certificate chain that describes the key itself.
  keyAttestation,

  /// Apple App Attest: a statement by Apple about this installation of the app.
  appAttestation,
}

/// How far this device supports a [DeviceKeyFeature] right now.
enum FeatureSupport {
  /// Works now, with the key in secure hardware.
  supported,

  /// Works, but without secure hardware. Needs `allowSoftware: true`.
  softwareOnly,

  /// The device can do it once the user enrols a biometric or sets a screen lock.
  setupRequired,

  /// Needs a newer version of the operating system.
  osTooOld,

  /// This platform or this hardware does not offer it.
  unavailable,
}

/// What the user must do each time a key or a stored value is used.
enum KeyProtection {
  /// Nothing. The key works silently, also in the background.
  none,

  /// Fingerprint or face. Enrolling a new biometric destroys the key.
  biometric,

  /// Fingerprint, face or the screen lock (PIN, pattern, password, passcode).
  biometricOrDeviceCredential,
}

/// Where a key really lives, as reported by the operating system.
enum SecurityLevel { software, trustedEnvironment, strongBox, secureEnclave }

/// Whether to place an Android key in StrongBox. Ignored on iOS.
enum StrongBoxPolicy {
  /// Use the normal secure hardware, which is much faster.
  never,

  /// Use StrongBox when the device has it.
  preferred,

  /// Fail when the device has no StrongBox.
  required,
}

/// What a key is for. A signing key cannot open envelopes and the reverse.
enum KeyPurpose { signing, agreement }

class KeyRequest {
  KeyRequest({
    required this.alias,
    required this.purpose,
    required this.protection,
    required this.strongBox,
    required this.replaceExisting,
    required this.allowSoftware,
    this.challenge,
  });

  String alias;
  KeyPurpose purpose;
  KeyProtection protection;
  StrongBoxPolicy strongBox;
  bool replaceExisting;
  bool allowSoftware;
  Uint8List? challenge;
}

/// A key on this device. Never contains the private key, which cannot be read by anyone.
class DeviceKey {
  DeviceKey({
    required this.alias,
    required this.purpose,
    required this.publicKey,
    required this.protection,
    required this.securityLevel,
    required this.certificateChain,
  });

  String alias;
  KeyPurpose purpose;

  /// DER SubjectPublicKeyInfo.
  Uint8List publicKey;
  KeyProtection protection;
  SecurityLevel securityLevel;

  /// DER X.509 certificates, leaf first. Empty unless the key was generated on Android with a challenge.
  List<Uint8List> certificateChain;
}

/// The text shown when a key or value needs the user's approval.
class PromptText {
  PromptText({required this.title, this.subtitle, required this.cancelLabel});

  /// The title on Android, the reason on iOS.
  String title;

  /// Android only.
  String? subtitle;
  String cancelLabel;
}

/// The result of Apple App Attest.
class AppAttestation {
  AppAttestation({required this.keyId, required this.attestationObject});

  /// Apple's base64 identifier of the App Attest key, which is not one of this package's keys.
  String keyId;

  /// CBOR, to be verified by a server.
  Uint8List attestationObject;
}

@HostApi()
abstract class DeviceKeysHostApi {
  @async
  FeatureSupport support(DeviceKeyFeature feature);

  @async
  DeviceKey generateKey(KeyRequest request);

  @async
  DeviceKey? findKey(String alias, KeyPurpose purpose);

  @async
  void deleteKey(String alias, KeyPurpose purpose);

  @async
  Uint8List sign(String alias, Uint8List data, PromptText prompt);

  @async
  Uint8List decrypt(String alias, Uint8List envelope, Uint8List associatedData, PromptText prompt);

  @async
  AppAttestation attestApp(Uint8List clientDataHash);

  @async
  void writeValue(String key, Uint8List value, KeyProtection protection, bool allowSoftware, PromptText prompt);

  @async
  Uint8List? readValue(String key, PromptText prompt);

  @async
  bool containsValue(String key);

  @async
  void deleteValue(String key);
}
