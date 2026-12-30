import 'package:flutter/services.dart';

import 'messages.g.dart';

/// Why a call failed.
enum DeviceKeysErrorCode {
  /// An argument is invalid, for example a challenge longer than Android accepts.
  invalidArgument,

  /// There is no key with this alias and purpose.
  keyNotFound,

  /// There is a key with this alias already and `replaceExisting` is false.
  keyExists,

  /// The key or stored value can never be used again, usually because the user enrolled a new biometric.
  keyInvalidated,

  /// The user closed the prompt, or it timed out.
  userCancelled,

  /// The prompt could not be shown, or the user could not be recognised.
  biometricUnavailable,

  /// Too many failed attempts. The user has to wait or unlock the device.
  lockedOut,

  /// Another prompt is already open.
  promptInProgress,

  /// The device cannot do this now. [DeviceKeysException.support] says why.
  unsupported,

  /// The secure hardware or the operating system's key store failed.
  hardwareUnavailable,

  /// The key could not be attested. The same call without a challenge may work.
  attestationFailed,

  /// The envelope or stored value was altered, or was made for another key.
  decryptionFailed,

  /// Anything else. See [DeviceKeysException.message].
  unknown,
}

/// The only exception this package throws for failures on the device.
class DeviceKeysException implements Exception {
  const DeviceKeysException(this.code, {this.message, this.support});

  final DeviceKeysErrorCode code;
  final String? message;

  /// The support level that caused [DeviceKeysErrorCode.unsupported], otherwise null.
  final FeatureSupport? support;

  @override
  String toString() =>
      'DeviceKeysException(${code.name}${support == null ? '' : ', ${support!.name}'}): ${message ?? 'no details'}';
}

/// Runs a platform call and turns its error into a [DeviceKeysException].
Future<T> guardPlatformCall<T>(Future<T> Function() call) async {
  try {
    return await call();
  } on MissingPluginException catch (e) {
    throw DeviceKeysException(
      DeviceKeysErrorCode.unsupported,
      message: e.message,
      support: FeatureSupport.unavailable,
    );
  } on PlatformException catch (e) {
    // Pigeon reports a platform without this plugin with this code instead of a MissingPluginException.
    if (e.code == 'channel-error') {
      throw DeviceKeysException(
        DeviceKeysErrorCode.unsupported,
        message: e.message,
        support: FeatureSupport.unavailable,
      );
    }
    throw DeviceKeysException(
      DeviceKeysErrorCode.values.asNameMap()[e.code] ?? DeviceKeysErrorCode.unknown,
      message: e.message,
      support: FeatureSupport.values.asNameMap()[e.details],
    );
  }
}
