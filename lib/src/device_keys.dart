import 'package:flutter/foundation.dart';

import 'device_keys_exception.dart';
import 'messages.g.dart';

const defaultPrompt = (title: 'Confirm it is you', cancelLabel: 'Cancel');

PromptText promptOrDefault(PromptText? prompt) =>
    prompt ?? PromptText(title: defaultPrompt.title, cancelLabel: defaultPrompt.cancelLabel);

/// Creates and uses P-256 keys whose private half never leaves the device's secure hardware.
///
/// Every method throws a [DeviceKeysException] when it fails. Check [support] first to learn what
/// this device can do: it uses the same test as the methods themselves.
class DeviceKeys {
  DeviceKeys({@visibleForTesting DeviceKeysHostApi? api}) : _api = api ?? DeviceKeysHostApi();

  final DeviceKeysHostApi _api;

  /// How far this device supports [feature] right now. The answer can change while the app runs,
  /// for example when the user enrols a fingerprint.
  Future<FeatureSupport> support(DeviceKeyFeature feature) => guardPlatformCall(() => _api.support(feature));

  /// The support level of every feature.
  Future<Map<DeviceKeyFeature, FeatureSupport>> supportAll() async => {
    for (final feature in DeviceKeyFeature.values) feature: await support(feature),
  };

  /// Creates a key for [sign].
  ///
  /// With a [challenge] (at most 128 bytes, from your server) Android also returns the certificate
  /// chain that attests the key. iOS ignores it: use [attestApp] there.
  ///
  /// An existing key is kept, and [DeviceKeysErrorCode.keyExists] thrown, unless [replaceExisting] is true.
  /// A device without secure hardware is refused unless [allowSoftware] is true.
  Future<DeviceKey> generateSigningKey(
    String alias, {
    Uint8List? challenge,
    KeyProtection protection = KeyProtection.none,
    StrongBoxPolicy strongBox = StrongBoxPolicy.preferred,
    bool replaceExisting = false,
    bool allowSoftware = false,
  }) => _generate(
    KeyRequest(
      alias: alias,
      purpose: KeyPurpose.signing,
      protection: protection,
      strongBox: strongBox,
      replaceExisting: replaceExisting,
      allowSoftware: allowSoftware,
      challenge: challenge,
    ),
  );

  /// Creates a key for [decrypt]. See [generateSigningKey] for the options.
  Future<DeviceKey> generateAgreementKey(
    String alias, {
    KeyProtection protection = KeyProtection.none,
    StrongBoxPolicy strongBox = StrongBoxPolicy.preferred,
    bool replaceExisting = false,
    bool allowSoftware = false,
  }) => _generate(
    KeyRequest(
      alias: alias,
      purpose: KeyPurpose.agreement,
      protection: protection,
      strongBox: strongBox,
      replaceExisting: replaceExisting,
      allowSoftware: allowSoftware,
    ),
  );

  Future<DeviceKey> _generate(KeyRequest request) {
    if (request.alias.isEmpty) throw ArgumentError.value(request.alias, 'alias', 'must not be empty');
    return guardPlatformCall(() => _api.generateKey(request));
  }

  /// The key with this alias, or null when there is none.
  Future<DeviceKey?> find(String alias, {KeyPurpose purpose = KeyPurpose.signing}) =>
      guardPlatformCall(() => _api.findKey(alias, purpose));

  /// Whether there is a key with this alias.
  Future<bool> exists(String alias, {KeyPurpose purpose = KeyPurpose.signing}) async =>
      await find(alias, purpose: purpose) != null;

  /// Deletes the key. Does nothing when there is none.
  Future<void> delete(String alias, {KeyPurpose purpose = KeyPurpose.signing}) =>
      guardPlatformCall(() => _api.deleteKey(alias, purpose));

  /// Signs [data] with ECDSA over SHA-256 and returns the DER signature.
  ///
  /// [data] is the message itself, not its hash. [prompt] is shown only for a protected key.
  Future<Uint8List> sign(String alias, Uint8List data, {PromptText? prompt}) =>
      guardPlatformCall(() => _api.sign(alias, data, promptOrDefault(prompt)));

  /// Opens an envelope that was sealed for the public key of [alias]. See `DeviceEnvelope`.
  Future<Uint8List> decrypt(
    String alias,
    Uint8List envelope, {
    Uint8List? associatedData,
    PromptText? prompt,
  }) => guardPlatformCall(
    () => _api.decrypt(alias, envelope, associatedData ?? Uint8List(0), promptOrDefault(prompt)),
  );

  /// iOS only. Asks Apple to attest this installation of the app. Needs a network connection.
  ///
  /// App Attest signs with a key of its own. To tie the statement to a key of this package, make
  /// [clientDataHash] the SHA-256 of your server's challenge followed by [DeviceKey.publicKey].
  Future<AppAttestation> attestApp(Uint8List clientDataHash) {
    if (clientDataHash.length != 32) {
      throw ArgumentError.value(clientDataHash.length, 'clientDataHash', 'must be a 32 byte SHA-256 hash');
    }
    return guardPlatformCall(() => _api.attestApp(clientDataHash));
  }
}
