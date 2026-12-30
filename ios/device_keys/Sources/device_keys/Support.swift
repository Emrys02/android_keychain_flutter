import CryptoKit
import DeviceCheck
import LocalAuthentication

/// The single place that decides what this device can do. `require` guards every real call with it.
enum Support {
  #if targetEnvironment(simulator)
    static let isSimulator = true
  #else
    static let isSimulator = false
  #endif

  private static var hardware: FeatureSupport {
    if isSimulator { return .softwareOnly }
    return SecureEnclave.isAvailable ? .supported : .unavailable
  }

  static func of(_ feature: DeviceKeyFeature) -> FeatureSupport {
    switch feature {
    case .signing, .agreement, .secureStorage: return hardware
    case .biometricSigning, .biometricAgreement, .biometricStorage:
      return prompted(.deviceOwnerAuthenticationWithBiometrics)
    case .credentialSigning, .credentialAgreement, .credentialStorage:
      return prompted(.deviceOwnerAuthentication)
    case .strongBox, .keyAttestation: return .unavailable
    case .appAttestation: return DCAppAttestService.shared.isSupported ? .supported : .unavailable
    }
  }

  static func require(_ feature: DeviceKeyFeature, allowSoftware: Bool) throws {
    let support = of(feature)
    guard support == .supported || (support == .softwareOnly && allowSoftware) else {
      throw unsupported(feature, support)
    }
  }

  private static func prompted(_ policy: LAPolicy) -> FeatureSupport {
    var error: NSError?
    if LAContext().canEvaluatePolicy(policy, error: &error) { return hardware }
    switch (error as? LAError)?.code {
    case .biometryNotEnrolled, .passcodeNotSet: return .setupRequired
    // Locked out for now, but set up and working.
    case .biometryLockout: return hardware
    default: return .unavailable
    }
  }
}
