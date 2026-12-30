import Foundation
import LocalAuthentication
import Security

/// Keychain items, each encrypted (ECIES) to a Secure Enclave key of its own.
///
/// Item: key ID (36, ASCII UUID) | ciphertext
struct ValueStore {
  private static let algorithm = SecKeyAlgorithm.eciesEncryptionCofactorVariableIVX963SHA256AESGCM
  private static let service = "device_keys.store"
  private static let idLength = 36

  let keys: KeychainKeys

  func write(_ name: String, value: Data, protection: KeyProtection) throws {
    // A fresh key for every write, so the old value survives until the new one is complete.
    let previous = try stored(name).map(Self.keyID)
    let id = UUID().uuidString
    let key = try keys.create(tag: Self.tag(name, id), protection: protection)
    do {
      var error: Unmanaged<CFError>?
      guard let publicKey = SecKeyCopyPublicKey(key),
        let sealed = SecKeyCreateEncryptedData(publicKey, Self.algorithm, value as CFData, &error) as Data?
      else { throw failure(error) }
      try save(name, Data(id.utf8) + sealed)
    } catch {
      try? keys.delete(tag: Self.tag(name, id))
      throw error
    }
    // The value is stored. A key left behind is harmless.
    if let previous { try? keys.delete(tag: Self.tag(name, previous)) }
  }

  func find(_ name: String, context: LAContext) throws -> (key: SecKey, sealed: Data)? {
    guard let item = try stored(name) else { return nil }
    guard let entry = try keys.find(tag: Self.tag(name, Self.keyID(item)), context: context) else {
      throw failure("keyInvalidated", "The key of this value no longer exists")
    }
    return (entry.key, Data(item.dropFirst(Self.idLength)))
  }

  /// Prompts when the value is protected.
  func open(_ item: (key: SecKey, sealed: Data)) throws -> Data {
    var error: Unmanaged<CFError>?
    guard let value = SecKeyCreateDecryptedData(item.key, Self.algorithm, item.sealed as CFData, &error) as Data? else {
      throw failure(error, otherwise: "decryptionFailed")
    }
    return value
  }

  func contains(_ name: String) throws -> Bool { try stored(name) != nil }

  func delete(_ name: String) throws {
    guard let item = try stored(name) else { return }
    let status = SecItemDelete(Self.query(name) as CFDictionary)
    guard status == errSecSuccess || status == errSecItemNotFound else { throw failure(status: status) }
    try keys.delete(tag: Self.tag(name, Self.keyID(item)))
  }

  private func stored(_ name: String) throws -> Data? {
    var query = Self.query(name)
    query[kSecReturnData] = true
    var result: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &result)
    if status == errSecItemNotFound { return nil }
    guard status == errSecSuccess, let data = result as? Data else { throw failure(status: status) }
    return data
  }

  private func save(_ name: String, _ data: Data) throws {
    let query = Self.query(name)
    var status = SecItemUpdate(query as CFDictionary, [kSecValueData: data] as CFDictionary)
    if status == errSecItemNotFound {
      let item = query.merging([
        kSecValueData: data,
        kSecAttrAccessible: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
      ]) { _, new in new }
      status = SecItemAdd(item as CFDictionary, nil)
    }
    guard status == errSecSuccess else { throw failure(status: status) }
  }

  private static func keyID(_ item: Data) -> String { String(decoding: item.prefix(idLength), as: UTF8.self) }

  private static func tag(_ name: String, _ id: String) -> String { "device_keys.store.\(id).\(name)" }

  private static func query(_ name: String) -> [CFString: Any] {
    [kSecClass: kSecClassGenericPassword, kSecAttrService: service, kSecAttrAccount: name]
  }
}
