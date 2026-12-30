import DeviceCheck
import Flutter
import Foundation
import LocalAuthentication

public class DeviceKeysPlugin: NSObject, FlutterPlugin {
  public static func register(with registrar: FlutterPluginRegistrar) {
    DeviceKeysHostApiSetup.setUp(binaryMessenger: registrar.messenger(), api: DeviceKeysApi())
  }
}

final class DeviceKeysApi: DeviceKeysHostApi {
  private let keys = KeychainKeys()
  private lazy var values = ValueStore(keys: keys)

  /// Held while keys or values change. Never while a prompt is open, so silent signing goes on behind one.
  private let changes = NSLock()

  func support(feature: DeviceKeyFeature) async throws -> FeatureSupport { Support.of(feature) }

  func generateKey(request: KeyRequest) async throws -> DeviceKey {
    try await background { [self] in
      try Support.require(feature(for: request.purpose, request.protection), allowSoftware: request.allowSoftware)
      changes.lock()
      defer { changes.unlock() }
      let tag = Self.tag(request.alias, request.purpose)
      if !request.replaceExisting, try keys.find(tag: tag) != nil {
        throw failure("keyExists", "There is a key named \(request.alias) already")
      }
      let key = try keys.create(tag: tag, protection: request.protection)
      // Only now, so a failure to create one leaves the old key in place.
      try keys.deleteOthers(tag: tag, keeping: key)
      return try describe(key, request.alias, request.purpose, request.protection)
    }
  }

  func findKey(alias: String, purpose: KeyPurpose) async throws -> DeviceKey? {
    try await background { [self] in
      guard let entry = try keys.find(tag: Self.tag(alias, purpose)) else { return nil }
      return try describe(entry.key, alias, purpose, entry.protection)
    }
  }

  func deleteKey(alias: String, purpose: KeyPurpose) async throws {
    try await background { [self] in
      try changes.withLock { try keys.delete(tag: Self.tag(alias, purpose)) }
    }
  }

  func sign(alias: String, data: FlutterStandardTypedData, prompt: PromptText) async throws -> FlutterStandardTypedData {
    try await background { [self] in
      let key = try requireKey(alias, .signing, prompt)
      var error: Unmanaged<CFError>?
      guard
        let signature = SecKeyCreateSignature(key, .ecdsaSignatureMessageX962SHA256, data.data as CFData, &error) as Data?
      else { throw failure(error) }
      return FlutterStandardTypedData(bytes: signature)
    }
  }

  func decrypt(
    alias: String, envelope: FlutterStandardTypedData, associatedData: FlutterStandardTypedData, prompt: PromptText
  ) async throws -> FlutterStandardTypedData {
    try await background { [self] in
      let parsed = try Envelope(envelope.data)
      let key = try requireKey(alias, .agreement, prompt)
      return FlutterStandardTypedData(bytes: try parsed.open(with: key, associatedData: associatedData.data))
    }
  }

  func attestApp(clientDataHash: FlutterStandardTypedData) async throws -> AppAttestation {
    try Support.require(.appAttestation, allowSoftware: false)
    let service = DCAppAttestService.shared
    do {
      let keyId = try await service.generateKey()
      let object = try await service.attestKey(keyId, clientDataHash: clientDataHash.data)
      return AppAttestation(keyId: keyId, attestationObject: FlutterStandardTypedData(bytes: object))
    } catch {
      throw failure("attestationFailed", error.localizedDescription)
    }
  }

  func writeValue(
    key: String, value: FlutterStandardTypedData, protection: KeyProtection, allowSoftware: Bool, prompt: PromptText
  ) async throws {
    try await background { [self] in
      try Support.require(storageFeature(for: protection), allowSoftware: allowSoftware)
      try changes.withLock { try values.write(key, value: value.data, protection: protection) }
    }
  }

  func readValue(key: String, prompt: PromptText) async throws -> FlutterStandardTypedData? {
    try await background { [self] in
      // A write in between would delete the key that was just looked up. The prompt comes after the lock.
      let sealed = try changes.withLock { try values.find(key, context: Self.context(prompt)) }
      return try sealed.map { FlutterStandardTypedData(bytes: try values.open($0)) }
    }
  }

  func containsValue(key: String) async throws -> Bool {
    try await background { [self] in try values.contains(key) }
  }

  func deleteValue(key: String) async throws {
    try await background { [self] in try changes.withLock { try values.delete(key) } }
  }

  // MARK: - Helpers

  /// Keychain calls block, and those that prompt block until the user answers.
  private func background<T>(_ work: @escaping () throws -> T) async throws -> T {
    try await withCheckedThrowingContinuation { continuation in
      DispatchQueue.global(qos: .userInitiated).async { continuation.resume(with: Result(catching: work)) }
    }
  }

  private func requireKey(_ alias: String, _ purpose: KeyPurpose, _ prompt: PromptText) throws -> SecKey {
    guard let entry = try keys.find(tag: Self.tag(alias, purpose), context: Self.context(prompt)) else {
      throw failure("keyNotFound", "There is no \(purpose) key named \(alias)")
    }
    return entry.key
  }

  private func describe(
    _ key: SecKey, _ alias: String, _ purpose: KeyPurpose, _ protection: KeyProtection
  ) throws -> DeviceKey {
    DeviceKey(
      alias: alias,
      purpose: purpose,
      publicKey: FlutterStandardTypedData(bytes: try KeychainKeys.publicKey(of: key)),
      protection: protection,
      securityLevel: Support.isSimulator ? .software : .secureEnclave,
      certificateChain: [])
  }

  private static func context(_ prompt: PromptText) -> LAContext {
    let context = LAContext()
    context.localizedReason = prompt.title
    context.localizedCancelTitle = prompt.cancelLabel
    return context
  }

  private static func tag(_ alias: String, _ purpose: KeyPurpose) -> String { "device_keys.\(purpose).\(alias)" }

  private func feature(for purpose: KeyPurpose, _ protection: KeyProtection) -> DeviceKeyFeature {
    switch (purpose, protection) {
    case (.signing, .none): return .signing
    case (.signing, .biometric): return .biometricSigning
    case (.signing, .biometricOrDeviceCredential): return .credentialSigning
    case (.agreement, .none): return .agreement
    case (.agreement, .biometric): return .biometricAgreement
    case (.agreement, .biometricOrDeviceCredential): return .credentialAgreement
    }
  }

  private func storageFeature(for protection: KeyProtection) -> DeviceKeyFeature {
    switch protection {
    case .none: return .secureStorage
    case .biometric: return .biometricStorage
    case .biometricOrDeviceCredential: return .credentialStorage
    }
  }
}
