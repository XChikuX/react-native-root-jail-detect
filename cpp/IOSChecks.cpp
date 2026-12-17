///
/// IOSChecks.cpp
///

#include "IOSChecks.hpp"
#include "HybridUrlSchemeProbe.hpp"
#include "IOSMatchers.hpp"
#include "SignalCatalog.hpp"
#include "TcpProbe.hpp"

#include <NitroModules/HybridObjectRegistry.hpp>

#include <chrono>
#include <cstring>
#include <limits.h>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

#if defined(__APPLE__)
#include <TargetConditionals.h>
#include <dirent.h>
#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <unistd.h>
#include <fstream>
#endif

namespace margelo::nitro::rootjaildetect {

  // Helpers are only referenced from the __APPLE__ body below; guard them so
  // the Android build (which compiles this file to keep the CMake source list
  // identical across platforms) does not emit -Wunused-function warnings.
#if defined(__APPLE__)
  namespace {

    // Build a `DetectionSignal` from a signal id by looking up the catalog
    // weight/severity. This is the same path AndroidChecks uses so that
    // changes to the signal catalog (id renames, weight tuning) flow through
    // to iOS without duplicating the literal values here. If the id is not in
    // the catalog (which should never happen for ids produced by this file),
    // we emit a zero-weight placeholder so the result stays well-formed.
    DetectionSignal buildSignal(std::string_view id, const std::string& evidence,
                                bool includeEvidence) noexcept {
      std::optional<SignalSpec> spec = lookupSignal(id);
      if (!spec.has_value()) {
        return DetectionSignal(
          std::string(id),
          platformForSignal(id),
          SignalCategory::DEBUGGER,
          Severity::LOW,
          0.0,
          true,
          0.0,
          includeEvidence ? std::optional<std::string>(evidence) : std::nullopt,
          std::nullopt
        );
      }
      return DetectionSignal(
        std::string(spec->id),
        platformForSignal(spec->id),
        spec->category,
        spec->severity,
        spec->score,
        true,
        spec->reliability,
        includeEvidence ? std::optional<std::string>(evidence) : std::nullopt,
        std::nullopt
      );
    }

    DetectionSignal unavailableSignal(std::string_view id) noexcept {
      return DetectionSignal(
        std::string(id),
        platformForSignal(id),
        SignalCategory::DEBUGGER,
        Severity::LOW,
        0.0,
        false,
        0.0,
        std::nullopt,
        true
      );
    }

    bool expired(std::chrono::steady_clock::time_point deadline) noexcept {
      return std::chrono::steady_clock::now() >= deadline;
    }

    // Hide Jailbreak removes `/var/jb` but leaves the preboot bootstrap in
    // place. Directory-name and marker rules are source-verified from
    // Dopamine's `DOEnvironmentManager.m`, Zebra's `Device.swift`, and
    // ElleKit's postinst. Sandbox reachability of `/private/preboot` is not
    // yet measured, so this is a bounded, best-effort hypothesis probe:
    // permission failures are silent, never positive.
    void scanPrebootResidue(std::chrono::steady_clock::time_point deadline,
                            bool includeEvidence,
                            IOSCheckResult& result) noexcept {
      constexpr size_t kMaxManifestEntries = 32;
      constexpr size_t kMaxChildrenPerManifest = 64;
      using DirHandle = std::unique_ptr<DIR, decltype(&::closedir)>;

      DirHandle preboot(::opendir("/private/preboot"), &::closedir);
      if (!preboot) {
        return;
      }

      bool residueEmitted = false;
      bool dopamineEmitted = false;
      bool palera1nEmitted = false;
      bool packagesEmitted = false;
      size_t manifests = 0;
      while (manifests++ < kMaxManifestEntries) {
        if (expired(deadline)) {
          result.partial = true;
          return;
        }
        dirent* manifestEntry = ::readdir(preboot.get());
        if (manifestEntry == nullptr) {
          break;
        }
        const std::string_view manifestName(manifestEntry->d_name);
        if (manifestName.empty() || manifestName == "." || manifestName == "..") {
          continue;
        }
        const std::string manifestPath =
          std::string("/private/preboot/") + std::string(manifestName);
        DirHandle manifest(::opendir(manifestPath.c_str()), &::closedir);
        if (!manifest) {
          continue;
        }

        size_t children = 0;
        while (children++ < kMaxChildrenPerManifest) {
          if (expired(deadline)) {
            result.partial = true;
            return;
          }
          dirent* childEntry = ::readdir(manifest.get());
          if (childEntry == nullptr) {
            break;
          }
          const std::string_view childName(childEntry->d_name);
          if (childName.empty() || childName == "." || childName == "..") {
            continue;
          }
          const std::string childPath = manifestPath + "/" + std::string(childName);
          struct stat childStatus {};
          if (::lstat(childPath.c_str(), &childStatus) != 0 ||
              !S_ISDIR(childStatus.st_mode)) {
            continue;
          }

          const bool modernDopamine = isModernDopaminePrebootResidueName(childName);
          const bool matchesResidueName = isPrebootResidueName(childName);
          const std::string procursusPath = childPath + "/procursus";
          struct stat procursusStatus {};
          const bool hasProcursus =
            ::stat(procursusPath.c_str(), &procursusStatus) == 0 &&
            S_ISDIR(procursusStatus.st_mode);
          bool hasDopamineMarker = false;
          bool hasPalera1nMarker = false;
          bool hasOtherMarker = false;
          bool hasKnownMarker = false;

          if (hasProcursus) {
            for (std::string_view marker : IOS_ROOTLESS_MARKERS) {
              const std::string markerPath = procursusPath + "/" + std::string(marker);
              struct stat markerStatus {};
              if (::stat(markerPath.c_str(), &markerStatus) != 0) {
                continue;
              }
              hasKnownMarker = true;
              if (marker == ".installed_dopamine") {
                hasDopamineMarker = true;
              } else if (isPalera1nMarkerName(marker)) {
                hasPalera1nMarker = true;
              } else if (marker == ".installed_nekojb" ||
                         marker == ".xia0o0o0o_jb_installed") {
                hasOtherMarker = true;
              }
            }

            if (!packagesEmitted) {
              constexpr const char* kPackageSuffixes[] = {
                "/Applications/Sileo.app",
                "/Applications/Zebra.app",
                "/usr/bin/dpkg",
              };
              for (const char* suffix : kPackageSuffixes) {
                const std::string packagePath = procursusPath + suffix;
                struct stat packageStatus {};
                if (::stat(packagePath.c_str(), &packageStatus) == 0) {
                  result.signals.push_back(buildSignal(
                    SignalId::IOS_JAILBREAK_BOOTSTRAP_PACKAGES,
                    "preboot-bootstrap-packages",
                    includeEvidence
                  ));
                  packagesEmitted = true;
                  break;
                }
              }
            }
          }

          if (!matchesResidueName && !hasKnownMarker) {
            continue;
          }
          if (!residueEmitted) {
            result.signals.push_back(buildSignal(
              SignalId::IOS_JAILBREAK_PREBOOT_RESIDUE,
              "preboot-jailbreak-residue",
              includeEvidence
            ));
            residueEmitted = true;
          }

          const IOSPrebootProfile profile = modernDopamine
            ? IOSPrebootProfile::DOPAMINE
            : classifyIOSPrebootProfile(
                hasDopamineMarker, hasPalera1nMarker, hasOtherMarker);
          if (profile == IOSPrebootProfile::DOPAMINE && !dopamineEmitted) {
            result.signals.push_back(buildSignal(
              SignalId::IOS_JAILBREAK_DOPAMINE,
              modernDopamine ? "preboot-dopamine-directory" : "preboot-dopamine-marker",
              includeEvidence
            ));
            dopamineEmitted = true;
          } else if (profile == IOSPrebootProfile::PALERA1N && !palera1nEmitted) {
            result.signals.push_back(buildSignal(
              SignalId::IOS_JAILBREAK_PALERA1N,
              "preboot-palera1n-marker",
              includeEvidence
            ));
            palera1nEmitted = true;
          }
        }
      }
    }

  } // namespace
#endif

  IOSCheckResult runIOSChecks(bool includeEvidence,
                              std::chrono::steady_clock::time_point deadline) noexcept {
    IOSCheckContext context;
    context.includeEvidence = includeEvidence;
    context.deadline = deadline;
    return runIOSChecks(context);
  }

  IOSCheckResult runIOSChecks(const IOSCheckContext& context) noexcept {
    const bool includeEvidence = context.includeEvidence;
    IOSCheckResult result;
#if defined(__APPLE__)
#if TARGET_OS_SIMULATOR
    result.signals.push_back(buildSignal(SignalId::IOS_SIMULATOR, "ios-simulator", includeEvidence));
    return result;
#else
    const auto deadline = context.deadline;
    if (expired(deadline)) {
      result.partial = true;
      result.signals.push_back(unavailableSignal(SignalId::IOS_CHECK_JAILBREAK));
      return result;
    }

    // Image 0 is the app's main executable. Its path anchors the app bundle so
    // the app's own name is not matched against the token corpus (see the
    // two-argument `matchLoadedImage`) and lets the TrollStore container probe
    // find markers the running app is allowed to read.
    const char* mainExecutable = _dyld_image_count() > 0 ? _dyld_get_image_name(0) : nullptr;
    const std::string_view mainExecutablePath =
      mainExecutable != nullptr ? std::string_view(mainExecutable) : std::string_view();

    // ---- Filesystem artifact probes -----------------------------------------
    // Table-driven (see IOSMatchers.hpp): every literal is evidence-backed;
    // classification is a pure table lookup per path, so a device exposing
    // BOTH rootless and classic artifacts (rootless bootstrap over rootful
    // remnants) reports both classes instead of the first one evaluated
    // (v0.12.0 order-coupling bug). Never probe the fabricated
    // `/private/preboot/<name>` or `/private/jb` literals: the stable link is
    // `/var/jb` (a symlink to `/private/var/jb`), and its preboot target is
    // tool-specific. Profile and sideload markers are probed below as their
    // own signals, not folded into these two artifact classes.
    bool rootlessArtifactFound = false;
    bool classicArtifactFound = false;
    bool rootlessSymlinkOnly = false;

    for (const IOSArtifactProbe& probe : IOS_ARTIFACT_PROBES) {
      struct stat status {};
      bool exists = ::stat(probe.path, &status) == 0;
      if (!exists && probe.symlinkProbe) {
        // `stat` follows symlinks: a dangling `/var/jb` (jailbreak deactivated,
        // bootstrap still laid down) is invisible to it. `lstat` sees the link
        // itself and counts it as a rootless artifact.
        struct stat linkStatus {};
        if (::lstat(probe.path, &linkStatus) == 0) {
          exists = true;
          rootlessSymlinkOnly = true;
        }
      }
      if (!exists) {
        continue;
      }
      switch (classifyIOSArtifactPath(probe.path)) {
        case IOSArtifactClass::ROOTLESS:
          rootlessArtifactFound = true;
          break;
        case IOSArtifactClass::CLASSIC:
          classicArtifactFound = true;
          break;
        case IOSArtifactClass::NONE:
          break;
      }
    }

    // Emit every matched class as its own stable signal id so callers can
    // reason about the jailbreak profile observed. Scoring deduplicates by
    // id, and a hybrid rootless+classic device is *more* compromised, not
    // less — both ids fire (40 combined weight, matching two independent
    // artifact classes; reviewed in ScoringTests).
    if (rootlessArtifactFound) {
      result.signals.push_back(
        buildSignal(SignalId::IOS_JAILBREAK_ROOTLESS,
                    rootlessSymlinkOnly ? "rootless-bootstrap-symlink" : "rootless-bootstrap-artifact",
                    includeEvidence)
      );
    }
    if (classicArtifactFound) {
      result.signals.push_back(
        buildSignal(SignalId::IOS_JAILBREAK_ARTIFACT, "known-jailbreak-artifact", includeEvidence)
      );
    }

    // ---- Rootless bootstrap software, Dopamine profile and TrollStore -------
    // Each probe is a cheap stat/readlink. Permission failures are unavailable
    // data, never evidence of compromise. All new checks share one budget check.
    if (expired(deadline)) {
      result.partial = true;
    } else {
      // Installed jailbreak software under `/var/jb` is independent
      // corroboration of the bootstrap link itself.
      if (rootlessArtifactFound) {
        for (std::string_view candidate : IOS_BOOTSTRAP_PACKAGE_PROBES) {
          const std::string path(candidate);
          struct stat status {};
          if (::stat(path.c_str(), &status) == 0) {
            result.signals.push_back(buildSignal(
              SignalId::IOS_JAILBREAK_BOOTSTRAP_PACKAGES,
              "rootless-bootstrap-packages",
              includeEvidence
            ));
            break;
          }
        }
      }

      // Dopamine: prefer the symlink target (source-verified `dopamine-<UUID>`
      // under /private/preboot); fall back to the bootstrap marker. Other
      // jailbreaks sometimes create the marker too, which is why it is only
      // the fallback.
      char linkTarget[PATH_MAX] {};
      const ssize_t linkLength = ::readlink("/var/jb", linkTarget, sizeof(linkTarget) - 1);
      bool dopamineFound = false;
      const char* dopamineEvidence = nullptr;
      if (linkLength >= 0) {
        linkTarget[linkLength] = '\0';
        if (isDopamineBootstrapTarget(linkTarget)) {
          dopamineFound = true;
          dopamineEvidence = "dopamine-bootstrap-target";
        }
      }
      if (!dopamineFound) {
        struct stat markerStatus {};
        if (::stat("/var/jb/.installed_dopamine", &markerStatus) == 0) {
          dopamineFound = true;
          dopamineEvidence = "dopamine-bootstrap-marker";
        }
      }
      if (dopamineFound) {
        result.signals.push_back(
          buildSignal(SignalId::IOS_JAILBREAK_DOPAMINE, dopamineEvidence, includeEvidence)
        );
      }

      // palera1n profile markers at the active root (Zebra Device.swift).
      bool palera1nFound = false;
      constexpr const char* kPalera1nMarkerPaths[] = {
        "/var/jb/.installed_palera1n",
        "/var/jb/.palecursus_strapped",
        "/.installed_palera1n",
        "/.palecursus_strapped",
      };
      for (const char* path : kPalera1nMarkerPaths) {
        struct stat markerStatus {};
        if (::stat(path, &markerStatus) == 0) {
          palera1nFound = true;
          break;
        }
      }
      if (palera1nFound) {
        result.signals.push_back(
          buildSignal(SignalId::IOS_JAILBREAK_PALERA1N, "palera1n-bootstrap-marker", includeEvidence)
        );
      }

      // Hidden/deactivated jailbreaks can leave the preboot bootstrap behind
      // after `/var/jb` is unlinked. Best-effort, hypothesis-weight only.
      scanPrebootResidue(deadline, includeEvidence, result);

      // Rootful jailbreaks make `/` writable; stock and rootless iOS keep it ro.
      struct statfs rootStatus {};
      if (::statfs("/", &rootStatus) == 0 &&
          isRootfsWritable(rootStatus.f_flags, static_cast<unsigned long>(MNT_RDONLY))) {
        result.signals.push_back(buildSignal(
          SignalId::IOS_JAILBREAK_ROOTFS_WRITABLE,
          "rootfs-mounted-writable",
          includeEvidence
        ));
      }

      // TrollStore: the running app's own container is readable and carries a
      // marker when TrollStore installed it. A chosen persistence helper is
      // marked inside the bundle. Fixed helper app paths catch the remaining
      // on-disk cases. `apple-magnifier://` is deliberately not probed.
      bool trollStoreFound = false;
      const char* trollStoreEvidence = nullptr;
      const std::string_view containerDir = deriveIOSBundleContainerDir(mainExecutablePath);
      if (!containerDir.empty()) {
        const std::string_view markers[] = {
          IOS_TROLLSTORE_MARKER,
          IOS_TROLLSTORE_LITE_MARKER,
        };
        for (std::string_view marker : markers) {
          const std::string markerPath =
            std::string(containerDir) + "/" + std::string(marker);
          struct stat status {};
          if (::stat(markerPath.c_str(), &status) == 0) {
            trollStoreFound = true;
            trollStoreEvidence = "trollstore-install-marker";
            break;
          }
        }
        if (!trollStoreFound) {
          const size_t executableSlash = mainExecutablePath.rfind('/');
          if (executableSlash != std::string_view::npos) {
            const std::string markerPath =
              std::string(mainExecutablePath.substr(0, executableSlash + 1)) +
              std::string(IOS_TROLLSTORE_PERSISTENCE_MARKER);
            struct stat status {};
            if (::stat(markerPath.c_str(), &status) == 0) {
              trollStoreFound = true;
              trollStoreEvidence = "trollstore-persistence-helper";
            }
          }
        }
      }
      constexpr const char* kTrollStoreHelperPaths[] = {
        "/Applications/TrollStorePersistenceHelper.app",
      };
      for (const char* path : kTrollStoreHelperPaths) {
        struct stat status {};
        if (::stat(path, &status) == 0) {
          trollStoreFound = true;
          trollStoreEvidence = "trollstore-helper-app";
          break;
        }
      }
      if (trollStoreFound) {
        result.signals.push_back(
          buildSignal(SignalId::IOS_SIDeload_TROLLSTORE, trollStoreEvidence, includeEvidence)
        );
      }
    }

    // ---- Developer Mode (iOS 16+) -------------------------------------------
    // One sysctl read; Developer Mode does not exist before iOS 16. Apple
    // allows apps to call sysctl but blocks some names with EPERM and changes
    // that set over time, so a failed read is reported as unavailable (no
    // data) rather than as "off". The marker also makes sandbox readability
    // measurable from the diagnostics export.
    if (__builtin_available(iOS 16.0, *)) {
      unsigned char statusBytes[8] {};
      size_t statusLength = sizeof(statusBytes);
      const std::optional<bool> developerMode =
        ::sysctlbyname(IOS_DEVELOPER_MODE_SYSCTL, statusBytes, &statusLength, nullptr, 0) == 0
          ? decodeDeveloperModeStatus(statusBytes, statusLength)
          : std::nullopt;
      if (!developerMode.has_value()) {
        result.signals.push_back(unavailableSignal(SignalId::IOS_CHECK_DEVELOPER_MODE));
      } else if (developerMode.value()) {
        result.signals.push_back(buildSignal(
          SignalId::IOS_SETTINGS_DEVELOPER_MODE,
          "amfi-developer-mode-status",
          includeEvidence
        ));
      }
    }

    if (expired(deadline)) {
      result.partial = true;
      result.signals.push_back(unavailableSignal(SignalId::IOS_CHECK_DYLD));
      return result;
    }

    // ---- dyld loaded-image scan ----------------------------------------------
    // Matching lives in `IOSMatchers.hpp` (pure, host-testable):
    // case-insensitive tokens, provenance rules for the rootless bootstrap
    // tree (`/var/jb/`) and roothide `.jbroot` references, plus renamed-Frida
    // gadget patterns. At most ONE dyld signal is emitted per pass — the
    // scan answers "is a hooking/injection image loaded", not "how many";
    // duplicate emissions would double-count the same evidence.
    // `mainExecutablePath` was captured above; reuse it for bundle-relative
    // matching so the app's own name never hits the token corpus.
    for (uint32_t index = 0; index < _dyld_image_count(); ++index) {
      const char* image = _dyld_get_image_name(index);
      if (image == nullptr) {
        continue;
      }
      const IOSImageVerdict verdict = matchLoadedImage(image, mainExecutablePath);
      if (verdict.frida) {
        result.signals.push_back(
          buildSignal(SignalId::IOS_DYLD_HOOK, "frida-or-gadget-image", includeEvidence)
        );
        break;
      }
      if (verdict.hook) {
        result.signals.push_back(
          buildSignal(SignalId::IOS_DYLD_HOOK, "suspicious-loaded-image", includeEvidence)
        );
        break;
      }
    }

    if (expired(deadline)) {
      result.partial = true;
      result.signals.push_back(unavailableSignal(SignalId::IOS_CHECK_DEBUGGER));
      return result;
    }

    int mib[] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, static_cast<int>(getpid())};
    kinfo_proc process {};
    size_t size = sizeof(process);
    if (::sysctl(mib, 4, &process, &size, nullptr, 0) == 0 &&
        (process.kp_proc.p_flag & P_TRACED) != 0) {
      result.debuggerDetected = true;
      result.signals.push_back(buildSignal(SignalId::IOS_DEBUGGER_SYSCTL, "sysctl-traced", includeEvidence));
    }

    // ---- Loopback TCP service probes (Frida / SSH) --------------------------
    if (expired(deadline)) {
      result.partial = true;
    } else {
      // Only probe the iOS-relevant Frida and SSH ports; ADB is Android-only.
      constexpr PortProbe kIOSProbes[] = {
        {22,    SignalId::IOS_NETWORK_SSH,   "ssh-listener"},
        {44,    SignalId::IOS_NETWORK_SSH,   "ssh-listener-alt"},
        {27042, SignalId::IOS_NETWORK_FRIDA, "frida-listener"},
      };
      std::vector<ProcFinding> networkFindings =
        probeLocalTcpServices(kIOSProbes, sizeof(kIOSProbes) / sizeof(kIOSProbes[0]), deadline);
      for (const ProcFinding& finding : networkFindings) {
        result.signals.push_back(buildSignal(finding.signalId, finding.evidence, includeEvidence));
      }
    }

    // ---- Sandbox write test -------------------------------------------------
    if (expired(deadline)) {
      result.partial = true;
      result.signals.push_back(unavailableSignal(SignalId::IOS_CHECK_SANDBOX));
    } else {
      constexpr const char* kSandboxTestPath = "/private/jbtest.txt";
      std::ofstream testFile(kSandboxTestPath);
      if (testFile.is_open()) {
        testFile << "jailbreak-test";
        testFile.close();
        std::remove(kSandboxTestPath);
        result.signals.push_back(
          buildSignal(SignalId::IOS_SANDBOX_WRITE, "sandbox-write-success", includeEvidence)
        );
      }
    }

    // ---- URL scheme checks --------------------------------------------------
    if (expired(deadline)) {
      result.partial = true;
    } else if (!context.urlSchemes.empty()) {
      std::shared_ptr<HybridUrlSchemeProbeSpec> probe = context.urlSchemeProbe;
      if (!probe) {
        try {
          std::shared_ptr<margelo::nitro::HybridObject> object =
            margelo::nitro::HybridObjectRegistry::createHybridObject("UrlSchemeProbe");
          probe = std::dynamic_pointer_cast<HybridUrlSchemeProbeSpec>(object);
        } catch (...) {
          probe = nullptr;
        }
        if (!probe) {
          // Fall back to the no-op stub so the runner can keep going.
          probe = std::make_shared<HybridUrlSchemeProbe>();
        }
      }
      try {
        bool anySchemeResponded = false;
        // Metadata for the per-scheme detail signals. Dynamic ids cannot live in
        // the static catalog, so they mirror the aggregate signal's spec but carry
        // a zero score — the aggregate below stays the single scoring contributor,
        // keeping the total identical whether or not per-scheme detail is enabled.
        const std::optional<SignalSpec> aggregateSpec =
          lookupSignal(SignalId::IOS_URLSCHEME_JAILBREAK_STORE);
        for (const std::string& scheme : context.urlSchemes) {
          // Each probe is a synchronous hop to the main thread, and the list
          // is caller-configurable, so honor the pass budget between schemes.
          // Schemes already answered still count; the rest are unavailable.
          if (expired(deadline)) {
            result.partial = true;
            result.signals.push_back(unavailableSignal(SignalId::IOS_CHECK_URLSCHEME));
            break;
          }
          bool canOpen = probe->canOpenUrl(scheme);
          if (canOpen) {
            anySchemeResponded = true;
            if (context.urlSchemesPerSignal) {
              result.signals.push_back(DetectionSignal(
                "ios.urlscheme." + scheme,
                Platform::IOS,
                aggregateSpec.has_value() ? aggregateSpec->category : SignalCategory::SANDBOX,
                aggregateSpec.has_value() ? aggregateSpec->severity : Severity::MEDIUM,
                0.0,
                true,
                aggregateSpec.has_value() ? aggregateSpec->reliability : 0.45,
                includeEvidence ? std::optional<std::string>(scheme + "://") : std::nullopt,
                std::nullopt
              ));
            }
          }
        }
        if (anySchemeResponded) {
          result.signals.push_back(buildSignal(SignalId::IOS_URLSCHEME_JAILBREAK_STORE,
                                               "jailbreak-store-schemes", includeEvidence));
        }
      } catch (...) {
        // `canOpenURL` can throw if a scheme is malformed or if UIKit is not
        // yet ready. Treat failure as unavailable, never as a detection.
        result.signals.push_back(unavailableSignal(SignalId::IOS_CHECK_URLSCHEME));
      }
    }
#endif
#else
    (void) includeEvidence;
#endif
    return result;
  }

} // namespace margelo::nitro::rootjaildetect
