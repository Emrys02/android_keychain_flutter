import 'dart:convert';

import 'package:device_keys/device_keys.dart';
import 'package:device_keys/src/messages.g.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

/// A real P-256 SubjectPublicKeyInfo: the curve's base point.
final _publicKey = base64.decode(
  'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEaxfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpZP40Li/hp/m47n60p8D54WK84zV2sxXs7LtkBoN79R9Q==',
);

void main() {
  final api = _FakeApi();
  final keys = DeviceKeys(api: api);
  final store = SecureStore(api: api);

  Matcher fails(DeviceKeysErrorCode code, [FeatureSupport? support]) => throwsA(
    isA<DeviceKeysException>().having((e) => e.code, 'code', code).having((e) => e.support, 'support', support),
  );

  test('asks for secure hardware and keeps existing keys by default', () async {
    await keys.generateSigningKey('a');
    expect(api.lastRequest!.purpose, KeyPurpose.signing);
    expect(api.lastRequest!.allowSoftware, isFalse);
    expect(api.lastRequest!.replaceExisting, isFalse);

    await keys.generateAgreementKey('a', protection: KeyProtection.biometric);
    expect(api.lastRequest!.purpose, KeyPurpose.agreement);
    expect(api.lastRequest!.protection, KeyProtection.biometric);
  });

  test('reports the support level of every feature', () async {
    final all = await keys.supportAll();
    expect(all.keys, DeviceKeyFeature.values);
    expect(all[DeviceKeyFeature.biometricAgreement], FeatureSupport.osTooOld);
    expect(all[DeviceKeyFeature.signing], FeatureSupport.supported);
  });

  group('turns platform errors into DeviceKeysException', () {
    for (final code in DeviceKeysErrorCode.values) {
      test(code.name, () async {
        api.error = PlatformException(code: code.name);
        await expectLater(keys.sign('a', Uint8List(0)), fails(code));
      });
    }

    test('with the support level that caused it', () async {
      api.error = PlatformException(code: 'unsupported', details: 'setupRequired');
      await expectLater(store.read('a'), fails(DeviceKeysErrorCode.unsupported, FeatureSupport.setupRequired));
    });

    test('for codes it does not know and platforms without the plugin', () async {
      api.error = PlatformException(code: 'surprise');
      await expectLater(keys.find('a'), fails(DeviceKeysErrorCode.unknown));
      api.error = PlatformException(code: 'channel-error');
      await expectLater(keys.find('a'), fails(DeviceKeysErrorCode.unsupported, FeatureSupport.unavailable));
    });
  });

  test('refuses arguments that can never work', () {
    expect(() => keys.generateSigningKey(''), throwsArgumentError);
    expect(() => keys.attestApp(Uint8List(31)), throwsArgumentError);
    expect(() => store.write('', Uint8List(0)), throwsArgumentError);
  });

  group('DeviceEnvelope', () {
    test('has the documented layout and never repeats itself', () {
      final plaintext = Uint8List(10);
      final first = DeviceEnvelope.seal(publicKey: _publicKey, plaintext: plaintext);
      final second = DeviceEnvelope.seal(publicKey: _publicKey, plaintext: plaintext);

      expect(first, hasLength(1 + 65 + 12 + 10 + 16));
      expect(first.first, DeviceEnvelope.version);
      expect(first[1], 4);
      expect(first.sublist(1, 66), isNot(second.sublist(1, 66)));
      expect(first.sublist(66, 78), isNot(second.sublist(66, 78)));
    });

    test('refuses other key formats', () {
      expect(() => DeviceEnvelope.seal(publicKey: Uint8List(91), plaintext: Uint8List(0)), throwsArgumentError);
      expect(
        () => DeviceEnvelope.seal(publicKey: _publicKey.sublist(26), plaintext: Uint8List(0)),
        throwsArgumentError,
      );
    });
  });
}

class _FakeApi implements DeviceKeysHostApi {
  KeyRequest? lastRequest;

  /// Thrown by the next call only.
  PlatformException? error;

  void _maybeThrow() {
    final next = error;
    error = null;
    if (next != null) throw next;
  }

  @override
  Future<FeatureSupport> support(DeviceKeyFeature feature) async =>
      feature == DeviceKeyFeature.biometricAgreement ? FeatureSupport.osTooOld : FeatureSupport.supported;

  @override
  Future<DeviceKey> generateKey(KeyRequest request) async {
    lastRequest = request;
    return DeviceKey(
      alias: request.alias,
      purpose: request.purpose,
      publicKey: _publicKey,
      protection: request.protection,
      securityLevel: SecurityLevel.trustedEnvironment,
      certificateChain: [],
    );
  }

  @override
  Future<DeviceKey?> findKey(String alias, KeyPurpose purpose) async {
    _maybeThrow();
    return null;
  }

  @override
  Future<Uint8List> sign(String alias, Uint8List data, PromptText prompt) async {
    _maybeThrow();
    return Uint8List(0);
  }

  @override
  Future<Uint8List?> readValue(String key, PromptText prompt) async {
    _maybeThrow();
    return null;
  }

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}
