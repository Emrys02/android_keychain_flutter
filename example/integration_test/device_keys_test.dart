import 'dart:convert';
import 'dart:io';

import 'package:device_keys/device_keys.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';

Matcher failsWith(DeviceKeysErrorCode code) =>
    throwsA(isA<DeviceKeysException>().having((e) => e.code, 'code', code));

/// Printed for tool/verify_vectors.mjs, which checks them with Node instead of our own code.
void vector(Map<String, Object> fields) => debugPrint('VECTOR ${jsonEncode(fields)}', wrapWidth: 100000);

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();
  final keys = DeviceKeys();
  final store = SecureStore();
  final message = utf8.encode('message Adé ₦');

  setUp(() async {
    for (final purpose in KeyPurpose.values) {
      await keys.delete('test', purpose: purpose);
    }
    await store.delete('test');
  });

  testWidgets('signs with a key that keeps its public half', (_) async {
    final key = await keys.generateSigningKey('test', allowSoftware: true);
    final found = await keys.find('test');

    expect(found!.publicKey, key.publicKey);
    expect(found.securityLevel, key.securityLevel);
    expect(found.protection, KeyProtection.none);
    final signature = await keys.sign('test', message);
    vector({
      'platform': Platform.operatingSystem,
      'publicKey': base64.encode(key.publicKey),
      'message': base64.encode(message),
      'signature': base64.encode(signature),
    });
  });

  testWidgets('keeps an existing key unless told to replace it', (_) async {
    final first = await keys.generateSigningKey('test', allowSoftware: true);
    await expectLater(keys.generateSigningKey('test', allowSoftware: true), failsWith(DeviceKeysErrorCode.keyExists));
    expect((await keys.find('test'))!.publicKey, first.publicKey);

    final second = await keys.generateSigningKey('test', allowSoftware: true, replaceExisting: true);
    expect(second.publicKey, isNot(first.publicKey));
    expect((await keys.find('test'))!.publicKey, second.publicKey);
  });

  testWidgets('deletes keys', (_) async {
    await keys.generateSigningKey('test', allowSoftware: true);
    await keys.delete('test');
    await keys.delete('test');
    expect(await keys.exists('test'), isFalse);
    await expectLater(keys.sign('test', message), failsWith(DeviceKeysErrorCode.keyNotFound));
  });

  testWidgets('signs many requests at once', (_) async {
    await keys.generateSigningKey('test', allowSoftware: true, strongBox: StrongBoxPolicy.never);
    final signatures = await Future.wait([for (var i = 0; i < 20; i++) keys.sign('test', message)]);
    expect(signatures.map(base64.encode).toSet(), hasLength(20));
  });

  testWidgets('opens envelopes sealed for this device only', (_) async {
    final key = await keys.generateAgreementKey('test', allowSoftware: true);
    final data = utf8.encode('context');
    final envelope = DeviceEnvelope.seal(publicKey: key.publicKey, plaintext: message, associatedData: data);

    expect(await keys.decrypt('test', envelope, associatedData: data), message);
    await expectLater(keys.decrypt('test', envelope), failsWith(DeviceKeysErrorCode.decryptionFailed));
    final altered = Uint8List.fromList(envelope)..last ^= 1;
    await expectLater(
      keys.decrypt('test', altered, associatedData: data),
      failsWith(DeviceKeysErrorCode.decryptionFailed),
    );
    await expectLater(keys.decrypt('test', Uint8List(5)), failsWith(DeviceKeysErrorCode.decryptionFailed));
    await keys.generateAgreementKey('test', allowSoftware: true, replaceExisting: true);
    await expectLater(
      keys.decrypt('test', envelope, associatedData: data),
      failsWith(DeviceKeysErrorCode.decryptionFailed),
    );
  });

  testWidgets('stores, replaces and deletes values', (_) async {
    expect(await store.read('test'), isNull);
    await store.write('test', message, allowSoftware: true);
    expect(await store.read('test'), message);
    await store.write('test', Uint8List(100000), allowSoftware: true);
    expect(await store.read('test'), hasLength(100000));
    await store.write('test', Uint8List(0), allowSoftware: true);
    expect(await store.read('test'), isEmpty);
    expect(await store.contains('test'), isTrue);
    await store.delete('test');
    expect(await store.contains('test'), isFalse);
    expect(await store.read('test'), isNull);
  });

  testWidgets('returns a certificate chain for a challenge on Android', (_) async {
    final key = await keys.generateSigningKey('test', challenge: utf8.encode('server challenge'), allowSoftware: true);
    if (Platform.isAndroid) {
      expect(key.certificateChain, isNotEmpty);
      vector({
        'platform': 'android-attestation',
        'publicKey': base64.encode(key.publicKey),
        'challenge': 'server challenge',
        'chain': key.certificateChain.map(base64.encode).toList(),
      });
      await expectLater(
        keys.generateSigningKey('test', challenge: Uint8List(129), allowSoftware: true, replaceExisting: true),
        failsWith(DeviceKeysErrorCode.invalidArgument),
      );
    } else {
      expect(key.certificateChain, isEmpty);
    }
  });

  testWidgets('support levels match what the calls do', (_) async {
    final support = await keys.supportAll();
    debugPrint('SUPPORT ${support.map((k, v) => MapEntry(k.name, v.name))}');

    final calls = <DeviceKeyFeature, Future<void> Function({required bool allowSoftware})>{
      for (final (protection, sign, agree, save) in [
        (KeyProtection.none, DeviceKeyFeature.signing, DeviceKeyFeature.agreement, DeviceKeyFeature.secureStorage),
        (
          KeyProtection.biometric,
          DeviceKeyFeature.biometricSigning,
          DeviceKeyFeature.biometricAgreement,
          DeviceKeyFeature.biometricStorage,
        ),
        (
          KeyProtection.biometricOrDeviceCredential,
          DeviceKeyFeature.credentialSigning,
          DeviceKeyFeature.credentialAgreement,
          DeviceKeyFeature.credentialStorage,
        ),
      ]) ...{
        sign: ({required allowSoftware}) => keys.generateSigningKey(
          'test',
          protection: protection,
          allowSoftware: allowSoftware,
          replaceExisting: true,
        ),
        agree: ({required allowSoftware}) => keys.generateAgreementKey(
          'test',
          protection: protection,
          allowSoftware: allowSoftware,
          replaceExisting: true,
        ),
        // Writing a protected value prompts on Android, which no one can answer here.
        if (protection == KeyProtection.none || support[save] != FeatureSupport.supported && support[save] != FeatureSupport.softwareOnly)
          save: ({required allowSoftware}) => store.write(
            'test',
            message,
            protection: protection,
            allowSoftware: allowSoftware,
          ),
      },
      DeviceKeyFeature.appAttestation: ({required allowSoftware}) => keys.attestApp(Uint8List(32)),
      DeviceKeyFeature.strongBox: ({required allowSoftware}) => keys.generateSigningKey(
        'test',
        strongBox: StrongBoxPolicy.required,
        allowSoftware: allowSoftware,
        replaceExisting: true,
      ),
    };

    for (final MapEntry(key: feature, value: call) in calls.entries) {
      // iOS documents that it ignores the StrongBox policy.
      if (feature == DeviceKeyFeature.strongBox && Platform.isIOS) continue;
      final level = support[feature]!;
      Matcher refuses() => throwsA(
        isA<DeviceKeysException>()
            .having((e) => e.code, 'code', DeviceKeysErrorCode.unsupported)
            .having((e) => e.support, 'support', level),
      );
      switch (level) {
        case FeatureSupport.supported:
          await expectLater(call(allowSoftware: false), completes, reason: feature.name);
        case FeatureSupport.softwareOnly:
          await expectLater(call(allowSoftware: false), refuses(), reason: feature.name);
          await expectLater(call(allowSoftware: true), completes, reason: feature.name);
        case FeatureSupport.setupRequired || FeatureSupport.osTooOld || FeatureSupport.unavailable:
          await expectLater(call(allowSoftware: true), refuses(), reason: feature.name);
      }
    }
  });
}
