///
/// HybridPackageManagerProbe.cpp
///
/// No-op C++ stub for Android PackageManager root package enumeration.
/// The real implementation is in Kotlin on Android.
///

#include "HybridPackageManagerProbe.hpp"

namespace margelo::nitro::rootjaildetect {

// The generated spec inherits `HybridObject` virtually, so this most-derived
// constructor must initialize the virtual base explicitly — a defaulted
// constructor would hit Nitro's throwing default `HybridObject()` instead.
HybridPackageManagerProbe::HybridPackageManagerProbe() : HybridObject(TAG) {}

std::vector<std::string> HybridPackageManagerProbe::getInstalledRootPackages() {
  // No-op on iOS/host. The Android implementation lives in Kotlin.
  return {};
}

std::vector<std::string> HybridPackageManagerProbe::getInstalledHidingPackages() {
  return {};
}

std::vector<std::string> HybridPackageManagerProbe::getInstalledRiskyPackages() {
  return {};
}

std::vector<std::string> HybridPackageManagerProbe::getInstalledCustomRomPackages() {
  return {};
}

std::optional<std::string> HybridPackageManagerProbe::getInstallerPackageName() {
  // iOS and host builds have no public installer-origin API.
  return std::nullopt;
}

std::string HybridPackageManagerProbe::getUserProfileState() {
  // No Android user/profile concept off-device or on iOS; never a claim.
  return "unknown";
}

std::optional<bool> HybridPackageManagerProbe::isDevelopmentSettingsEnabled() {
  // No Settings.Global off-device or on iOS; unknown, never false.
  return std::nullopt;
}

size_t HybridPackageManagerProbe::getExternalMemorySize() noexcept {
  return sizeof(*this);
}

} // namespace margelo::nitro::rootjaildetect
