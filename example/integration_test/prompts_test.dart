import 'dart:convert';

import 'package:device_keys/device_keys.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';

/// Run it on a phone with an enrolled biometric and approve every prompt.
///
/// It proves nothing on the iOS simulator, which lets protected keys be used without asking.
void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();
  final keys = DeviceKeys();
  final store = SecureStore();
  final prompt = PromptText(title: 'Approve this test', cancelLabel: 'Cancel');
  final message = utf8.encode('approved');

  tearDown(() async {
    await keys.delete('prompted');
    await keys.delete('prompted', purpose: KeyPurpose.agreement);
    await store.delete('prompted');
  });

  Future<bool> canUse(DeviceKeyFeature feature) async {
    final support = await keys.support(feature);
    debugPrint('SUPPORT ${feature.name}: ${support.name}');
    return support == FeatureSupport.supported || support == FeatureSupport.softwareOnly;
  }

  testWidgets('signs after approval', (_) async {
    if (!await canUse(DeviceKeyFeature.biometricSigning)) return markTestSkipped('No biometric');
    final key = await keys.generateSigningKey('prompted', protection: KeyProtection.biometric, allowSoftware: true);
    expect((await keys.find('prompted'))!.protection, KeyProtection.biometric);
    final signature = await keys.sign('prompted', message, prompt: prompt);
    debugPrint(
      'VECTOR ${jsonEncode({'platform': 'prompted', 'publicKey': base64.encode(key.publicKey), 'message': base64.encode(message), 'signature': base64.encode(signature)})}',
      wrapWidth: 100000,
    );
  });

  testWidgets('opens an envelope after approval', (_) async {
    if (!await canUse(DeviceKeyFeature.biometricAgreement)) return markTestSkipped('No biometric agreement');
    final key = await keys.generateAgreementKey('prompted', protection: KeyProtection.biometric, allowSoftware: true);
    final envelope = DeviceEnvelope.seal(publicKey: key.publicKey, plaintext: message);
    expect(await keys.decrypt('prompted', envelope, prompt: prompt), message);
  });

  testWidgets('reads a value after approval', (_) async {
    if (!await canUse(DeviceKeyFeature.biometricStorage)) return markTestSkipped('No biometric');
    await store.write('prompted', message, protection: KeyProtection.biometric, allowSoftware: true, prompt: prompt);
    expect(await store.read('prompted', prompt: prompt), message);
  });
}
