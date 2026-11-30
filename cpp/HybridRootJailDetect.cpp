///
/// HybridRootJailDetect.cpp
///

#include "HybridRootJailDetect.hpp"
#include "HybridAppStoreReceiptProbe.hpp"
#include "HybridPackageManagerProbe.hpp"
#include "HybridSecurityWatchdog.hpp"
#include "UserProfileResolver.hpp"

#include <NitroModules/HybridObjectRegistry.hpp>
#include <NitroModules/Promise.hpp>

#if defined(__ANDROID__)
#include <fbjni/fbjni.h>
#endif

#include <algorithm>
#include <cmath>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace margelo::nitro::rootjaildetect {

  HybridRootJailDetect::HybridRootJailDetect()
    : HybridObject(TAG),
      _configuration(std::make_shared<RootJailDetectConfiguration>()) {}

  void HybridRootJailDetect::configure(const RootJailDetectOptions& options) {
    // Validate everything before applying anything, so a rejected call never
    // leaves the configuration half-updated (for example a new `minScore`
    // applied while the invalid `timeoutMs` in the same call throws).
    if (options.minScore.has_value() &&
        (!std::isfinite(options.minScore.value()) || options.minScore.value() < 0.0 ||
         options.minScore.value() > 100.0)) {
      throw std::invalid_argument("minScore must be a finite value from 0 to 100.");
    }
    if (options.timeoutMs.has_value() &&
        (!std::isfinite(options.timeoutMs.value()) || options.timeoutMs.value() <= 0.0)) {
      throw std::invalid_argument("timeoutMs must be a positive finite value.");
    }

    std::scoped_lock lock(_configuration->mutex);
    // Keep previous values when an option is omitted (`undefined`), matching
    // the public contract that `configure()` only updates provided fields.
    if (options.minScore.has_value()) {
      _configuration->options.minScore = options.minScore.value();
    }
    if (options.timeoutMs.has_value()) {
      _configuration->options.timeoutMs = options.timeoutMs.value();
    }
    if (options.includeEvidence.has_value()) {
      _configuration->options.includeEvidence = options.includeEvidence.value();
    }
    if (options.treatDebuggerAsCompromise.has_value()) {
      _configuration->options.treatDebuggerAsCompromise = options.treatDebuggerAsCompromise.value();
    }
    if (options.enablePlayIntegrity.has_value()) {
      _configuration->options.enablePlayIntegrity = options.enablePlayIntegrity.value();
    }
    if (options.urlSchemes.has_value()) {
      if (options.urlSchemes.value().schemes.has_value()) {
        // Drop empty and repeated entries: an empty scheme can never respond,
        // and a duplicate would cost a second main-thread hop per pass and
        // emit a duplicate per-scheme signal. First occurrence wins.
        std::vector<std::string> schemes;
        for (const std::string& scheme : options.urlSchemes.value().schemes.value()) {
          if (scheme.empty() ||
              std::find(schemes.begin(), schemes.end(), scheme) != schemes.end()) {
            continue;
          }
          schemes.push_back(scheme);
        }
        _configuration->options.urlSchemes = std::move(schemes);
      }
      if (options.urlSchemes.value().perSchemeSignals.has_value()) {
        _configuration->options.urlSchemesPerSignal = options.urlSchemes.value().perSchemeSignals.value();
      }
    }
  }

  std::shared_ptr<Promise<CompromiseAssessment>> HybridRootJailDetect::checkDetailed() {
    std::shared_ptr<RootJailDetectConfiguration> configuration = _configuration;
    return Promise<CompromiseAssessment>::async([configuration]() -> CompromiseAssessment {
      ResolvedRootJailDetectOptions options;
      {
        std::scoped_lock lock(configuration->mutex);
        options = configuration->options;
      }
      return assessDevice(options);
    });
  }

  std::shared_ptr<Promise<CompromiseAssessment>> HybridRootJailDetect::assessRisk() {
    return checkDetailed();
  }

  std::shared_ptr<Promise<InstallOrigin>> HybridRootJailDetect::getInstallOrigin() {
    // Provenance resolution is informational and never feeds the scored
    // signal catalog. It must not block the JS caller thread, so the Android
    // PackageManager binder query runs on a Nitro worker thread and the iOS
    // StoreKit verification runs in the Swift probe's own Task.
#if defined(__APPLE__)
    // iOS path: Swift App Store probe. The probe lookup follows the same
    // pattern used by `IOSChecks.cpp` for `UrlSchemeProbe` — iOS is safe to
    // construct synchronously (no fbjni/ThreadScope required). The probe
    // itself is async (StoreKit 2 `AppTransaction.shared`), so chain its
    // Promise rather than blocking a worker thread on it.
    std::shared_ptr<HybridAppStoreReceiptProbeSpec> probe;
    try {
      std::shared_ptr<margelo::nitro::HybridObject> object =
        margelo::nitro::HybridObjectRegistry::createHybridObject("AppStoreReceiptProbe");
      probe = std::dynamic_pointer_cast<HybridAppStoreReceiptProbeSpec>(object);
    } catch (...) {
      probe = nullptr;
    }
    if (!probe) {
      probe = std::make_shared<HybridAppStoreReceiptProbe>();
    }
    std::shared_ptr<Promise<InstallOrigin>> result = Promise<InstallOrigin>::create();
    try {
      std::shared_ptr<Promise<std::string>> statePromise = probe->getReceiptState();
      // A rejected probe (Swift `throws`, StoreKit failure, registry miss)
      // or an unexpected value must collapse to UNKNOWN — never to a claimed
      // origin. Inability to inspect is not evidence of sideloading.
      statePromise->addOnResolvedListener(
        [result](const std::string& state) { result->resolve(resolveIOSInstallOrigin(state)); });
      statePromise->addOnRejectedListener(
        [result](const std::exception_ptr&) { result->resolve(InstallOrigin::UNKNOWN); });
    } catch (...) {
      result->resolve(InstallOrigin::UNKNOWN);
    }
    return result;
#else
    return Promise<InstallOrigin>::async([]() -> InstallOrigin {
      // Android path: PackageManager installer record. The PackageManager
      // binder call lives inside the Kotlin edge, so we delegate through the
      // same HybridObject pattern. Failure modes (registry miss, R8 rename,
      // missing context) all collapse to UNKNOWN — inability to inspect is
      // never evidence of sideloading.
      std::shared_ptr<HybridPackageManagerProbeSpec> probe;
      try {
        std::shared_ptr<margelo::nitro::HybridObject> object =
          margelo::nitro::HybridObjectRegistry::createHybridObject("PackageManagerProbe");
        probe = std::dynamic_pointer_cast<HybridPackageManagerProbeSpec>(object);
      } catch (...) {
        probe = nullptr;
      }
      if (!probe) {
        probe = std::make_shared<HybridPackageManagerProbe>();
      }
      std::optional<std::string> installer;
      try {
        installer = probe->getInstallerPackageName();
      } catch (...) {
        installer = std::nullopt;
      }
      return resolveAndroidInstallOrigin(installer);
    });
#endif
  }

  std::shared_ptr<Promise<UserProfile>> HybridRootJailDetect::getUserProfile() {
    // Informational context, never part of the scored catalog. iOS has no
    // per-app Android-style user profiles, so it always resolves UNKNOWN.
#if defined(__ANDROID__)
    return Promise<UserProfile>::async([]() -> UserProfile {
      std::string state = "unknown";
      // Nitro worker-pool threads are natively created: the registry lookup
      // and the Kotlin edge call must resolve app classes through the app
      // classloader, otherwise the lookup misses and degrades to the stub.
      facebook::jni::ThreadScope::WithClassLoader([&] {
        std::shared_ptr<HybridPackageManagerProbeSpec> probe;
        try {
          std::shared_ptr<margelo::nitro::HybridObject> object =
            margelo::nitro::HybridObjectRegistry::createHybridObject("PackageManagerProbe");
          probe = std::dynamic_pointer_cast<HybridPackageManagerProbeSpec>(object);
        } catch (...) {
          probe = nullptr;
        }
        if (!probe) {
          probe = std::make_shared<HybridPackageManagerProbe>();
        }
        try {
          state = probe->getUserProfileState();
        } catch (...) {
          state = "unknown";
        }
      });
      return resolveUserProfile(state);
    });
#else
    std::shared_ptr<Promise<UserProfile>> result = Promise<UserProfile>::create();
    result->resolve(UserProfile::UNKNOWN);
    return result;
#endif
  }

  std::shared_ptr<HybridSecurityWatchdogSpec> HybridRootJailDetect::getWatchdog() {
    // `getWatchdog()` is a synchronous JS entry point, so serialize only the
    // one-time handle creation; the watchdog itself owns its lifecycle lock.
    std::scoped_lock lock(_configuration->mutex);
    if (!_watchdog) {
      _watchdog = std::make_shared<HybridSecurityWatchdog>(_configuration);
    }
    return _watchdog;
  }

  size_t HybridRootJailDetect::getExternalMemorySize() noexcept {
    return sizeof(*this);
  }

} // namespace margelo::nitro::rootjaildetect
