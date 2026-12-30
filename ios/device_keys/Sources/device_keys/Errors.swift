import Foundation
import LocalAuthentication
import Security

/// Names match DeviceKeysErrorCode in Dart.
func failure(_ code: String, _ message: String?) -> DeviceKeysError {
  DeviceKeysError(code: code, message: message, details: nil)
}

/// The support level travels as `details`, by its Dart name.
func unsupported(_ feature: DeviceKeyFeature, _ support: FeatureSupport) -> DeviceKeysError {
  DeviceKeysError(code: "unsupported", message: "\(feature) is \(support)", details: "\(support)")
}

func failure(status: OSStatus) -> DeviceKeysError {
  let message = SecCopyErrorMessageString(status, nil) as String? ?? "OSStatus \(status)"
  switch status {
  case errSecUserCanceled: return failure("userCancelled", message)
  case errSecItemNotFound: return failure("keyNotFound", message)
  default: return failure("hardwareUnavailable", message)
  }
}

/// Takes over the error of a Security framework call. `otherwise` is used when the cause is not the user or the prompt.
func failure(_ error: Unmanaged<CFError>?, otherwise code: String = "hardwareUnavailable") -> DeviceKeysError {
  guard let error = error?.takeRetainedValue() as Error? as NSError? else { return failure(code, nil) }
  let message = error.localizedDescription
  if error.domain == LAErrorDomain, let reason = LAError.Code(rawValue: error.code) {
    switch reason {
    case .userCancel, .appCancel, .systemCancel, .userFallback: return failure("userCancelled", message)
    case .biometryLockout: return failure("lockedOut", message)
    default: return failure("biometricUnavailable", message)
    }
  }
  if error.domain == NSOSStatusErrorDomain, error.code == Int(errSecUserCanceled) {
    return failure("userCancelled", message)
  }
  return failure(code, message)
}
