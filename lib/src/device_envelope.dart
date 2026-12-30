import 'dart:convert';
import 'dart:math';

import 'package:flutter/foundation.dart';
import 'package:pointycastle/export.dart';

/// Encrypts data that only one device can open, with `DeviceKeys.decrypt`.
///
/// Normally a server does this. The format, for implementing it elsewhere:
///
/// ```text
/// envelope = 0x01 | ephemeral public key (65 bytes, uncompressed point) | IV (12) | ciphertext | tag (16)
/// Z        = ECDH P-256 of the ephemeral and the device key (x coordinate, 32 bytes)
/// key      = HKDF-SHA256(ikm = Z, salt = empty, length = 32,
///                        info = "device_keys/envelope/v1" | ephemeral point | device point)
/// ciphertext, tag = AES-256-GCM(key, IV, plaintext, associated data)
/// ```
abstract final class DeviceEnvelope {
  static const version = 1;
  static const _pointLength = 65;
  static const _ivLength = 12;

  /// The fixed DER prefix of every uncompressed P-256 SubjectPublicKeyInfo.
  static final Uint8List _spkiPrefix = base64.decode('MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgA=');

  /// Seals [plaintext] for [publicKey], the DER SubjectPublicKeyInfo of an agreement key.
  static Uint8List seal({required Uint8List publicKey, required Uint8List plaintext, Uint8List? associatedData}) {
    final random = Random.secure();
    Uint8List randomBytes(int length) => Uint8List.fromList(List.generate(length, (_) => random.nextInt(256)));

    final curve = ECCurve_secp256r1();
    final devicePoint = pointOf(publicKey);
    final deviceKey = ECPublicKey(curve.curve.decodePoint(devicePoint), curve);

    final generator = ECKeyGenerator()
      ..init(
        ParametersWithRandom(
          ECKeyGeneratorParameters(curve),
          FortunaRandom()..seed(KeyParameter(randomBytes(32))),
        ),
      );
    final ephemeral = generator.generateKeyPair();
    final ephemeralPoint = ephemeral.publicKey.Q!.getEncoded(false);

    final agreement = ECDHBasicAgreement()..init(ephemeral.privateKey);
    final secret = _fixedLength(agreement.calculateAgreement(deviceKey), 32);

    final hkdf = HKDFKeyDerivator(SHA256Digest())
      ..init(
        HkdfParameters(
          secret,
          32,
          Uint8List(0),
          Uint8List.fromList([...utf8.encode('device_keys/envelope/v1'), ...ephemeralPoint, ...devicePoint]),
        ),
      );
    final key = hkdf.process(Uint8List(0));

    final iv = randomBytes(_ivLength);
    final cipher = GCMBlockCipher(AESEngine())
      ..init(true, AEADParameters(KeyParameter(key), 128, iv, associatedData ?? Uint8List(0)));
    return Uint8List.fromList([version, ...ephemeralPoint, ...iv, ...cipher.process(plaintext)]);
  }

  /// The uncompressed point inside a P-256 SubjectPublicKeyInfo.
  @visibleForTesting
  static Uint8List pointOf(Uint8List spki) {
    final valid =
        spki.length == _spkiPrefix.length + _pointLength &&
        listEquals(Uint8List.sublistView(spki, 0, _spkiPrefix.length), _spkiPrefix) &&
        spki[_spkiPrefix.length] == 4;
    if (!valid) throw ArgumentError('publicKey is not an uncompressed P-256 SubjectPublicKeyInfo');
    return Uint8List.sublistView(spki, _spkiPrefix.length);
  }

  static Uint8List _fixedLength(BigInt value, int length) {
    final bytes = Uint8List(length);
    var rest = value;
    for (var i = length - 1; i >= 0; i--) {
      bytes[i] = (rest & BigInt.from(0xff)).toInt();
      rest = rest >> 8;
    }
    return bytes;
  }
}
