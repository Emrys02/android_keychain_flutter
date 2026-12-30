#
# To learn more about a Podspec see http://guides.cocoapods.org/syntax/podspec.html.
# Run `pod lib lint device_keys.podspec` to validate before publishing.
#
Pod::Spec.new do |s|
  s.name             = 'device_keys'
  s.version          = '2.0.0'
  s.summary          = 'Hardware-backed P-256 keys for Flutter.'
  s.description      = <<-DESC
Signing, key agreement, attestation and secure storage with Secure Enclave keys.
                       DESC
  s.homepage         = 'https://github.com/Emrys02/android_keychain_flutter'
  s.license          = { :file => '../LICENSE' }
  s.author           = 'Emrys02'
  s.source           = { :path => '.' }
  s.source_files = 'device_keys/Sources/device_keys/**/*.swift'
  s.dependency 'Flutter'
  s.platform = :ios, '15.0'

  # Flutter.framework does not contain a i386 slice.
  s.pod_target_xcconfig = { 'DEFINES_MODULE' => 'YES', 'EXCLUDED_ARCHS[sdk=iphonesimulator*]' => 'i386' }
  s.swift_version = '5.0'

  s.resource_bundles = {'device_keys_privacy' => ['device_keys/Sources/device_keys/PrivacyInfo.xcprivacy']}
end
