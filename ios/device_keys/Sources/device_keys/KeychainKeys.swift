import Foundation
import LocalAuthentication
import Security

/// P-256 private keys in the Secure Enclave, listed in the keychain. Blocking: call it off the main thread.
///
/// The keychain has no reliable way to read an access control back, so the label records the protection.
struct KeychainKeys {
  /// The fixed DER prefix of every uncompressed P-256 SubjectPublicKeyInfo.
  private static let spkiPrefix = Data(base64Encoded: "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgA=")!

  struct Entry {
    let key: SecKey
    let protection: KeyProtection
  }

  func create(tag: String, protection: KeyProtection) throws -> SecKey {
    var accessError: Unmanaged<CFError>?
    guard let access = Self.accessControl(protection, error: &accessError) else { throw failure(accessError) }
    var attributes: [CFString: Any] = [
      kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
      kSecAttrKeySizeInBits: 256,
      kSecPrivateKeyAttrs: [
        kSecAttrIsPermanent: true,
        kSecAttrApplicationTag: Data(tag.utf8),
        kSecAttrLabel: "\(protection.rawValue)",
        kSecAttrAccessControl: access,
      ] as [CFString: Any],
    ]
    if !Support.isSimulator { attributes[kSecAttrTokenID] = kSecAttrTokenIDSecureEnclave }

    var error: Unmanaged<CFError>?
    guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else { throw failure(error) }
    return key
  }

  /// Finds a key. `context` carries the text of the prompt that using a protected key will show.
  func find(tag: String, context: LAContext? = nil) throws -> Entry? {
    var query = Self.query(tag)
    query[kSecReturnRef] = true
    query[kSecReturnAttributes] = true
    if let context { query[kSecUseAuthenticationContext] = context }
    var result: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &result)
    if status == errSecItemNotFound { return nil }
    guard status == errSecSuccess, let item = result as? [CFString: Any], let ref = item[kSecValueRef] else {
      throw failure(status: status)
    }
    let label = (item[kSecAttrLabel] as? String).flatMap(Int.init)
    guard let protection = label.flatMap(KeyProtection.init) else {
      throw failure("hardwareUnavailable", "The keychain entry has no protection label")
    }
    return Entry(key: ref as! SecKey, protection: protection)
  }

  /// Deletes the other keys with this tag: the keychain allows several, and an interrupted call may have left some.
  func deleteOthers(tag: String, keeping key: SecKey) throws {
    guard let kept = (SecKeyCopyAttributes(key) as? [CFString: Any])?[kSecAttrApplicationLabel] as? Data else {
      throw failure("hardwareUnavailable", "The new key has no identifier")
    }
    var query = Self.query(tag)
    query[kSecMatchLimit] = kSecMatchLimitAll
    query[kSecReturnAttributes] = true
    var result: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &result)
    guard status == errSecSuccess, let items = result as? [[CFString: Any]] else { throw failure(status: status) }
    for case let label as Data in items.map({ $0[kSecAttrApplicationLabel] }) where label != kept {
      var other = Self.query(tag)
      other[kSecAttrApplicationLabel] = label
      let status = SecItemDelete(other as CFDictionary)
      guard status == errSecSuccess || status == errSecItemNotFound else { throw failure(status: status) }
    }
  }

  func delete(tag: String) throws {
    let status = SecItemDelete(Self.query(tag) as CFDictionary)
    guard status == errSecSuccess || status == errSecItemNotFound else { throw failure(status: status) }
  }

  /// The DER SubjectPublicKeyInfo, the same format Android uses.
  static func publicKey(of key: SecKey) throws -> Data { spkiPrefix + (try publicPoint(of: key)) }

  /// The uncompressed point.
  static func publicPoint(of key: SecKey) throws -> Data {
    var error: Unmanaged<CFError>?
    guard let publicKey = SecKeyCopyPublicKey(key),
      let point = SecKeyCopyExternalRepresentation(publicKey, &error) as Data?
    else { throw failure(error) }
    return point
  }

  private static func query(_ tag: String) -> [CFString: Any] {
    [
      kSecClass: kSecClassKey,
      kSecAttrKeyClass: kSecAttrKeyClassPrivate,
      kSecAttrApplicationTag: Data(tag.utf8),
    ]
  }

  private static func accessControl(_ protection: KeyProtection, error: inout Unmanaged<CFError>?) -> SecAccessControl? {
    // Without a prompt the key must also work in the background, while the phone is locked.
    let accessible =
      protection == .none ? kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly : kSecAttrAccessibleWhenUnlockedThisDeviceOnly
    var flags: SecAccessControlCreateFlags = Support.isSimulator ? [] : .privateKeyUsage
    switch protection {
    case .none: break
    case .biometric: flags.insert(.biometryCurrentSet)
    case .biometricOrDeviceCredential: flags.insert(.userPresence)
    }
    return SecAccessControlCreateWithFlags(nil, accessible, flags, &error)
  }
}
