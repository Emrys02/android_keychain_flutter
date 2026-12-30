import 'dart:convert';
import 'dart:typed_data';

import 'package:device_keys/device_keys.dart';
import 'package:material_ui/material_ui.dart';

void main() => runApp(const MaterialApp(title: 'device_keys', home: DemoPage()));

class DemoPage extends StatefulWidget {
  const DemoPage({super.key});

  @override
  State<DemoPage> createState() => _DemoPageState();
}

class _DemoPageState extends State<DemoPage> {
  final _keys = DeviceKeys();
  final _store = SecureStore();
  final _prompt = PromptText(title: 'Approve this test', cancelLabel: 'Cancel');

  var _protection = KeyProtection.none;
  var _strongBox = StrongBoxPolicy.never;
  var _support = <DeviceKeyFeature, FeatureSupport>{};
  var _log = 'Pick a protection, then run a test.';

  @override
  void initState() {
    super.initState();
    _refreshSupport();
  }

  Future<void> _refreshSupport() async {
    final support = await _keys.supportAll();
    if (mounted) setState(() => _support = support);
  }

  Future<void> _run(String name, Future<String> Function() action) async {
    final watch = Stopwatch()..start();
    String result;
    try {
      result = await action();
    } on DeviceKeysException catch (e) {
      result = '$e';
    }
    if (mounted) setState(() => _log = '$name (${watch.elapsedMilliseconds} ms)\n$result');
  }

  // allowSoftware lets this demo run on emulators. A real app should think twice.
  Future<String> _sign() async {
    final key = await _keys.generateSigningKey(
      'demo',
      challenge: utf8.encode('challenge from a server'),
      protection: _protection,
      strongBox: _strongBox,
      replaceExisting: true,
      allowSoftware: true,
    );
    final watch = Stopwatch()..start();
    final signature = await _keys.sign('demo', utf8.encode('hello'), prompt: _prompt);
    return 'Key in ${key.securityLevel.name}, ${key.certificateChain.length} certificates\n'
        'Signature took ${watch.elapsedMilliseconds} ms\n${base64.encode(signature)}';
  }

  Future<String> _decrypt() async {
    final key = await _keys.generateAgreementKey(
      'demo',
      protection: _protection,
      strongBox: _strongBox,
      replaceExisting: true,
      allowSoftware: true,
    );
    final envelope = DeviceEnvelope.seal(publicKey: key.publicKey, plaintext: utf8.encode('for this phone only'));
    return utf8.decode(await _keys.decrypt('demo', envelope, prompt: _prompt));
  }

  Future<String> _storeValue() async {
    await _store.write(
      'demo',
      utf8.encode('a stored secret'),
      protection: _protection,
      allowSoftware: true,
      prompt: _prompt,
    );
    return utf8.decode((await _store.read('demo', prompt: _prompt))!);
  }

  Future<String> _attestApp() async {
    final result = await _keys.attestApp(Uint8List(32));
    return 'App Attest key ${result.keyId}, ${result.attestationObject.length} bytes';
  }

  Future<String> _deleteAll() async {
    await _keys.delete('demo');
    await _keys.delete('demo', purpose: KeyPurpose.agreement);
    await _store.delete('demo');
    return 'Signing key left: ${await _keys.exists('demo')}, value left: ${await _store.contains('demo')}';
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('device_keys')),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          DropdownButton<KeyProtection>(
            value: _protection,
            isExpanded: true,
            items: [for (final p in KeyProtection.values) DropdownMenuItem(value: p, child: Text('Protection: ${p.name}'))],
            onChanged: (value) => setState(() => _protection = value!),
          ),
          DropdownButton<StrongBoxPolicy>(
            value: _strongBox,
            isExpanded: true,
            items: [for (final p in StrongBoxPolicy.values) DropdownMenuItem(value: p, child: Text('StrongBox: ${p.name}'))],
            onChanged: (value) => setState(() => _strongBox = value!),
          ),
          Wrap(
            spacing: 8,
            children: [
              FilledButton(onPressed: () => _run('Sign', _sign), child: const Text('Sign')),
              FilledButton(onPressed: () => _run('Decrypt', _decrypt), child: const Text('Decrypt')),
              FilledButton(onPressed: () => _run('Store', _storeValue), child: const Text('Store')),
              FilledButton(onPressed: () => _run('App Attest', _attestApp), child: const Text('App Attest')),
              OutlinedButton(onPressed: () => _run('Delete', _deleteAll), child: const Text('Delete all')),
              OutlinedButton(onPressed: _refreshSupport, child: const Text('Refresh support')),
            ],
          ),
          Padding(padding: const EdgeInsets.symmetric(vertical: 16), child: SelectableText(_log)),
          for (final MapEntry(key: feature, value: support) in _support.entries)
            ListTile(dense: true, title: Text(feature.name), trailing: Text(support.name)),
        ],
      ),
    );
  }
}
