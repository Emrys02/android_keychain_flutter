import 'package:flutter/foundation.dart';

import 'device_keys_exception.dart';
import 'device_keys.dart';
import 'messages.g.dart';

/// Stores small values encrypted under a hardware key. Values never leave the device in a backup.
class SecureStore {
  SecureStore({@visibleForTesting DeviceKeysHostApi? api}) : _api = api ?? DeviceKeysHostApi();

  final DeviceKeysHostApi _api;

  /// Stores [value], replacing the previous one.
  ///
  /// With a [protection] other than none the user must approve every [read]. Android also asks when
  /// writing; iOS does not.
  Future<void> write(
    String key,
    Uint8List value, {
    KeyProtection protection = KeyProtection.none,
    bool allowSoftware = false,
    PromptText? prompt,
  }) {
    if (key.isEmpty) throw ArgumentError.value(key, 'key', 'must not be empty');
    return guardPlatformCall(() => _api.writeValue(key, value, protection, allowSoftware, promptOrDefault(prompt)));
  }

  /// The stored value, or null when there is none.
  Future<Uint8List?> read(String key, {PromptText? prompt}) =>
      guardPlatformCall(() => _api.readValue(key, promptOrDefault(prompt)));

  /// Whether a value is stored. Never prompts.
  Future<bool> contains(String key) => guardPlatformCall(() => _api.containsValue(key));

  /// Deletes the value and its key. Does nothing when there is none.
  Future<void> delete(String key) => guardPlatformCall(() => _api.deleteValue(key));
}
