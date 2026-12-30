import CryptoKit
import Foundation

/// Opens the format documented on DeviceEnvelope in Dart.
struct Envelope {
  private static let version: UInt8 = 1
  private static let pointLength = 65
  private static let info = Data("device_keys/envelope/v1".utf8)

  let ephemeralPoint: Data
  private let sealed: Data

  init(_ bytes: Data) throws {
    let bytes = Data(bytes)
    guard bytes.count >= 1 + Self.pointLength + 12 + 16, bytes[0] == Self.version else {
      throw failure("decryptionFailed", "Not a version 1 envelope")
    }
    ephemeralPoint = Data(bytes[1..<(1 + Self.pointLength)])
    sealed = Data(bytes[(1 + Self.pointLength)...])
  }

  func open(with privateKey: SecKey, associatedData: Data) throws -> Data {
    let attributes: [CFString: Any] = [
      kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
      kSecAttrKeyClass: kSecAttrKeyClassPublic,
      kSecAttrKeySizeInBits: 256,
    ]
    var error: Unmanaged<CFError>?
    guard let ephemeralKey = SecKeyCreateWithData(ephemeralPoint as CFData, attributes as CFDictionary, &error) else {
      throw failure(error, otherwise: "decryptionFailed")
    }
    let devicePoint = try KeychainKeys.publicPoint(of: privateKey)
    guard
      let secret = SecKeyCopyKeyExchangeResult(
        privateKey, .ecdhKeyExchangeStandard, ephemeralKey, [:] as CFDictionary, &error) as Data?
    else { throw failure(error) }

    let key = HKDF<SHA256>.deriveKey(
      inputKeyMaterial: SymmetricKey(data: secret),
      info: Self.info + ephemeralPoint + devicePoint,
      outputByteCount: 32)
    do {
      return try AES.GCM.open(AES.GCM.SealedBox(combined: sealed), using: key, authenticating: associatedData)
    } catch {
      throw failure("decryptionFailed", "The envelope was altered or made for another key")
    }
  }
}
