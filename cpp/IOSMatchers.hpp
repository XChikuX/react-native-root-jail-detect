///
/// IOSMatchers.hpp
///
/// Pure, side-effect-free matching logic for the iOS detection path
/// (WS-I-C/WS-I-D of the iOS remediation plan). Extracted from
/// `IOSChecks.cpp` so the artifact-path classification and the dyld
/// loaded-image matching are fixture-testable on the host, exactly like the
/// Android `ProcParsers` split.
///
/// Everything here is deterministic over input strings: no filesystem, no
/// dyld APIs, no platform headers. `IOSChecks.cpp` owns the impure side
/// (stat/lstat/_dyld) and calls into these helpers.
///
/// Verified-observable policy (see README "Threat Model"):
///   - Every literal in `IOS_ARTIFACT_PROBES` is backed by public evidence
///     (jailbreak tool documentation or source). Unverifiable literals
///     (`.installed_palera1n`, the bare `/private/preboot/<name>` forms, the
///     fabricated TrollStore bundle paths) were removed rather than shipped
///     as implied coverage. `.installed_dopamine` and the TrollStore container
///     markers ARE source-verified and are probed by `IOSChecks.cpp` as
///     separate profile/sideload signals.
///   - `/private/jb` is NOT a rootless path: `/var` is a symlink to
///     `/private/var`, so `/var/jb` is already the canonical link. The bogus
///     literal was removed in the 0.17.1 cleanup.
///   - Roothide-class environments randomize their bootstrap path and are a
///     documented false-negative ceiling for path-based checks; the
///     `/.jbroot` image-location rule below catches *loaded* roothide
///     artifacts but not a hidden, inactive bootstrap.
///

#pragma once

#include <algorithm>
#include <array>
#include <cctype>
#include <cstddef>
#include <optional>
#include <string_view>

namespace margelo::nitro::rootjaildetect {

  /// Classification of an iOS jailbreak artifact path. Profile-specific
  /// classes (Dopamine/palera1n/TrollStore) have no verified filesystem
  /// observables as of 2026-08 and are therefore not probeable; their signal
  /// ids remain in the public catalog but nothing feeds them.
  enum class IOSArtifactClass {
    NONE,     ///< Not a known artifact path.
    CLASSIC,  ///< Rootful-era artifact at a classic rootfs path.
    ROOTLESS, ///< Rootless bootstrap artifact (iOS 15+ convention).
  };

  /// One filesystem probe: a path and the class a positive `stat`/`lstat`
  /// result belongs to. `symlinkProbe` marks paths where a dangling symlink
  /// (found via `lstat` after `stat` fails) still counts as an artifact —
  /// a `/var/jb` left dangling means the jailbreak is deactivated but the
  /// bootstrap is still laid down on disk.
  struct IOSArtifactProbe {
    const char* path;
    IOSArtifactClass clazz;
    bool symlinkProbe;
  };

  /// The probe table. Evidence-backed entries only:
  ///   - `/var/jb`: the rootless bootstrap symlink convention shared by
  ///     Dopamine, palera1n rootless, and procursus-based bootstraps. Its
  ///     target is under `/private/preboot` and is tool-specific (Dopamine
  ///     uses `dopamine-<UUID>/procursus`), so only the stable link is probed.
  ///   - `/var/jb/usr/lib/{TweakInject,TweakLoader}.dylib`: tweak-injection
  ///     locations used by rootless bootstraps (ElleKit / Dopamine).
  ///   - Classic rootful artifacts: Cydia.app, MobileSubstrate.dylib,
  ///     procursus/palera1n strap markers, Sileo/Zebra app bundles, and
  ///     TrollHelper.app (TrollStore's README documents the latter in
  ///     `/Applications` as the persistence helper on jailbroken iOS 14).
  inline constexpr std::array<IOSArtifactProbe, 11> IOS_ARTIFACT_PROBES{{
    {"/var/jb", IOSArtifactClass::ROOTLESS, true},
    {"/var/jb/usr/lib/TweakInject.dylib", IOSArtifactClass::ROOTLESS, false},
    {"/var/jb/usr/lib/TweakLoader.dylib", IOSArtifactClass::ROOTLESS, false},
    {"/Applications/Cydia.app", IOSArtifactClass::CLASSIC, false},
    {"/Applications/Sileo.app", IOSArtifactClass::CLASSIC, false},
    {"/Applications/Zebra.app", IOSArtifactClass::CLASSIC, false},
    {"/Applications/TrollHelper.app", IOSArtifactClass::CLASSIC, false},
    {"/Library/MobileSubstrate/MobileSubstrate.dylib", IOSArtifactClass::CLASSIC, false},
    {"/.procursus_strapped", IOSArtifactClass::CLASSIC, false},
    {"/.palecursus_strapped", IOSArtifactClass::CLASSIC, false},
    {"/.installed_palera1n", IOSArtifactClass::CLASSIC, false},
  }};

  /// Classify an existing path into its artifact class. Classification is a
  /// pure table lookup — deliberately NOT substring matching — so a path
  /// belongs to exactly one class regardless of probe iteration order
  /// (fixes the order-coupled classification shipped in v0.12.0).
  inline IOSArtifactClass classifyIOSArtifactPath(std::string_view path) noexcept {
    for (const IOSArtifactProbe& probe : IOS_ARTIFACT_PROBES) {
      if (path == probe.path) {
        return probe.clazz;
      }
    }
    return IOSArtifactClass::NONE;
  }

  /// Verdict for one loaded dyld image. `hook` and `frida` are disjoint
  /// classes reported under distinct evidence strings; both map to the same
  /// `ios.dyld.hook` catalog weight upstream.
  struct IOSImageVerdict {
    bool hook = false;   ///< Hooking/injection framework (incl. provenance rule).
    bool frida = false;  ///< Frida agent or renamed gadget.
    const char* token = nullptr; ///< Matched token (for evidence); null when no match.
  };

  namespace detail {

    /// ASCII-only lowercase of a path component for case-insensitive
    /// matching. Paths from dyld are ASCII on iOS; non-ASCII bytes pass
    /// through unchanged (they never match a token).
    inline char asciiLower(char c) noexcept {
      return static_cast<char>(
        std::tolower(static_cast<unsigned char>(c))
      );
    }

    inline bool containsCI(std::string_view haystack, std::string_view needle) noexcept {
      if (needle.empty() || haystack.size() < needle.size()) {
        return false;
      }
      const size_t last = haystack.size() - needle.size();
      for (size_t i = 0; i <= last; ++i) {
        size_t j = 0;
        while (j < needle.size() &&
               asciiLower(haystack[i + j]) == needle[j]) {
          ++j;
        }
        if (j == needle.size()) {
          return true;
        }
      }
      return false;
    }

  } // namespace detail

  /// Rootless bootstrap software installed under `/var/jb`. These paths are
  /// independent corroboration of the `/var/jb` link: a bootstrap *with*
  /// installed package tooling is active, not merely laid down. Evidence:
  /// Dopamine ships Sileo/Zebra; procursus-based bootstraps provide `dpkg`.
  ///
  /// TweakInject/TweakLoader deliberately do NOT appear here: they are already
  /// in `IOS_ARTIFACT_PROBES` and would let one file count as both the 20-point
  /// rootless signal and the 20-point bootstrap-packages signal.
  inline constexpr std::array<std::string_view, 3> IOS_BOOTSTRAP_PACKAGE_PROBES{{
    "/var/jb/Applications/Sileo.app",
    "/var/jb/Applications/Zebra.app",
    "/var/jb/usr/bin/dpkg",
  }};

  /// TrollStore writes a marker at the root of every app container it
  /// installs (`_TrollStore` for TrollStore, `_TrollStoreLite` for Lite) and
  /// marks a helper inside the host bundle when that app is the persistence
  /// helper. These are source-verified (`Shared/TSUtil.h`, `RootHelper/main.m`)
  /// and readable by the running app from its own container.
  inline constexpr std::string_view IOS_TROLLSTORE_MARKER = "_TrollStore";
  inline constexpr std::string_view IOS_TROLLSTORE_LITE_MARKER = "_TrollStoreLite";
  inline constexpr std::string_view IOS_TROLLSTORE_PERSISTENCE_MARKER =
    ".TrollStorePersistenceHelper";

  /// palera1n / procursus rootless markers. Zebra's `Device.swift` keys on
  /// both (with `systemRootPrefix` `/` for rootful and `/var/jb` for rootless).
  inline constexpr std::string_view IOS_PALERA1N_MARKER = ".installed_palera1n";
  inline constexpr std::string_view IOS_PALECURSUS_MARKER = ".palecursus_strapped";

  inline bool isPalera1nMarkerName(std::string_view name) noexcept {
    return name == IOS_PALERA1N_MARKER || name == IOS_PALECURSUS_MARKER;
  }

  /// Source-cited rootless bootstrap markers (ElleKit postinst, Zebra,
  /// Dopamine's legacy-root filter). The preboot scan iterates this canonical
  /// table; tests pin its contents directly.
  inline constexpr std::array<std::string_view, 7> IOS_ROOTLESS_MARKERS{{
    ".installed_dopamine",
    IOS_PALERA1N_MARKER,
    IOS_PALECURSUS_MARKER,
    ".installed_fugu15max",
    ".installed_meowbrek",
    ".installed_nekojb",
    ".xia0o0o0o_jb_installed",
  }};

  /// Dopamine's `locateJailbreakRoot` scans the active preboot manifest for
  /// `dopamine-` + 6 chars (Dopamine 2+) and legacy `jb-` + 6 chars (Dopamine
  /// 1.x / other rootless tools). Hide Jailbreak unlinks `/var/jb` but leaves
  /// these directories in place, so they are residue evidence even when the
  /// active probes are blind.
  inline bool isModernDopaminePrebootResidueName(std::string_view name) noexcept {
    return name.size() == 15 && name.rfind("dopamine-", 0) == 0;
  }

  inline bool isLegacyPrebootResidueName(std::string_view name) noexcept {
    return name.size() == 9 && name.rfind("jb-", 0) == 0;
  }

  inline bool isPrebootResidueName(std::string_view name) noexcept {
    return isModernDopaminePrebootResidueName(name) ||
      isLegacyPrebootResidueName(name);
  }

  enum class IOSPrebootProfile { NONE, DOPAMINE, PALERA1N, OTHER };

  /// Mirrors Dopamine's legacy filter: palera1n wins over a stray dopamine
  /// marker; NekoJB/xina explicitly disqualify Dopamine attribution.
  inline IOSPrebootProfile classifyIOSPrebootProfile(
    bool hasDopamineMarker, bool hasPalera1nMarker, bool hasOtherMarker) noexcept {
    if (hasPalera1nMarker) {
      return IOSPrebootProfile::PALERA1N;
    }
    if (hasOtherMarker) {
      return IOSPrebootProfile::OTHER;
    }
    if (hasDopamineMarker) {
      return IOSPrebootProfile::DOPAMINE;
    }
    return IOSPrebootProfile::NONE;
  }

  /// Derive the bundle container directory (parent of `<App>.app`) from the
  /// main executable path. Returns an empty view when the path has too few
  /// components; callers must treat that as "cannot probe", never as evidence.
  inline std::string_view deriveIOSBundleContainerDir(
    std::string_view mainExecutablePath) noexcept {
    const size_t executableSlash = mainExecutablePath.rfind('/');
    if (executableSlash == std::string_view::npos || executableSlash == 0) {
      return {};
    }
    const std::string_view bundlePath = mainExecutablePath.substr(0, executableSlash);
    const size_t bundleSlash = bundlePath.rfind('/');
    if (bundleSlash == std::string_view::npos || bundleSlash == 0) {
      return {};
    }
    return bundlePath.substr(0, bundleSlash);
  }

  /// Dopamine's bootstrap root is
  /// `/private/preboot/<UUID>/dopamine-<UUID>/procursus`, so the `/var/jb`
  /// symlink target identifies the profile without reading inside it.
  inline bool isDopamineBootstrapTarget(std::string_view readlinkTarget) noexcept {
    return detail::containsCI(readlinkTarget, "dopamine-");
  }

  /// Rootful jailbreaks remount `/` writable (or mount a writable fakefs);
  /// stock and rootless iOS keep the system volume read-only. `readOnlyFlag`
  /// is supplied by the platform caller (MNT_RDONLY / ST_RDONLY) so this
  /// helper stays fixture-testable on the host.
  inline bool isRootfsWritable(unsigned long flags, unsigned long readOnlyFlag) noexcept {
    return readOnlyFlag != 0 && (flags & readOnlyFlag) == 0;
  }

  /// Match a loaded dyld image path against the injection/hooking corpus.
  ///
  /// Rules (WS-I-E):
  ///   - Case-insensitive token match (a renamed `ElleKit` build with any
  ///     capitalization is caught; v0.12.0 missed all non-lowercase variants).
  ///   - Tokens are lowercase; callers pass the raw path.
  ///   - Provenance rule: any image loaded from the rootless bootstrap tree
  ///     (`/var/jb/`) or referencing a roothide `.jbroot` bootstrap counts as
  ///     hook-class evidence by location, catching fully renamed frameworks.
  ///   - At most one verdict per image; the caller emits at most one dyld
  ///     signal per pass (documented — do not "fix" into duplicate scoring).
  inline IOSImageVerdict matchLoadedImage(std::string_view imagePath) noexcept {
    IOSImageVerdict verdict;
    if (imagePath.empty()) {
      return verdict;
    }

    constexpr std::string_view kHookTokens[] = {
      // Hooking frameworks (lowercase; matched case-insensitively).
      "mobilesubstrate",
      "cydiasubstrate", // on-disk name on older rootful setups
      "substitute",
      "libhooker",
      "ellekit",
      "rosalie",
      "cynject",
      // jjolano/shadow ships Shadow.dylib, ShadowCore.dylib and
      // Shadow.framework; keep the tokens specific to avoid a generic
      // "shadow" substring false positive.
      "shadowcore",
      "shadow.dylib",
      "shadow.framework",
    };
    for (std::string_view token : kHookTokens) {
      if (detail::containsCI(imagePath, token)) {
        verdict.hook = true;
        verdict.token = "token";
        return verdict;
      }
    }

    constexpr std::string_view kFridaTokens[] = {
      "frida",
      "libgadget",
      "gadget.dylib",
    };
    for (std::string_view token : kFridaTokens) {
      if (detail::containsCI(imagePath, token)) {
        verdict.frida = true;
        verdict.token = "frida-token";
        return verdict;
      }
    }

    // Provenance rule: loaded from the rootless bootstrap tree or a roothide
    // randomized bootstrap. These path shapes are exclusive to jailbreak
    // packaging — no stock image resolves under `/var/jb/` or a `.jbroot`
    // symlink (the roothide convention: every directory containing a Mach-O
    // carries a `.jbroot` symlink; dyld paths reference it via
    // `@loader_path/.jbroot/...`).
    if (imagePath.find("/var/jb/") != std::string_view::npos ||
        imagePath.find("/.jbroot") != std::string_view::npos) {
      verdict.hook = true;
      verdict.token = "bootstrap-path";
      return verdict;
    }

    return verdict;
  }

  /// Match a loaded image with the app's own identity taken out of the
  /// picture. `mainExecutablePath` is the path of the app's main executable
  /// (`<container>/<Name>.app/<Name>`).
  ///
  /// Every image the app ships is loaded from inside its own bundle
  /// directory, so the bundle name is part of each of those paths. Without
  /// this, an app whose name contains a token (for example `FridaKahlo.app`
  /// or `Substitute Teacher.app`) would report a hook image on every clean
  /// device. Rules:
  ///   - The main executable itself is never an injected image.
  ///   - For images inside the app bundle, only the path *below* the bundle
  ///     directory is matched, so an embedded `Frameworks/FridaGadget.dylib`
  ///     in a repackaged app is still caught.
  ///   - Images outside the bundle are matched on their full path, unchanged.
  inline IOSImageVerdict matchLoadedImage(std::string_view imagePath,
                                          std::string_view mainExecutablePath) noexcept {
    if (mainExecutablePath.empty()) {
      return matchLoadedImage(imagePath);
    }
    if (imagePath == mainExecutablePath) {
      return IOSImageVerdict{};
    }
    const size_t lastSlash = mainExecutablePath.rfind('/');
    if (lastSlash == std::string_view::npos || lastSlash == 0) {
      return matchLoadedImage(imagePath);
    }
    // Bundle directory including the trailing slash.
    const std::string_view bundleDir = mainExecutablePath.substr(0, lastSlash + 1);
    if (imagePath.size() > bundleDir.size() &&
        imagePath.substr(0, bundleDir.size()) == bundleDir) {
      return matchLoadedImage(imagePath.substr(bundleDir.size()));
    }
    return matchLoadedImage(imagePath);
  }

  /// AMFI sysctl that reports iOS 16+ Developer Mode. Not Apple-documented:
  /// the name and the "non-zero means on" meaning come from public reverse
  /// engineering of the Predator implant (Jamf Threat Labs, Jan/Mar 2026,
  /// crediting Google GTIG). XNU's open-source kernel keeps the state in
  /// `developer_mode_state()` and registers no sysctl for it, so this one is
  /// provided by the closed-source AMFI kext.
  inline constexpr const char* IOS_DEVELOPER_MODE_SYSCTL = "security.mac.amfi.developer_mode_status";

  /// Decode a successful `sysctlbyname` read of `IOS_DEVELOPER_MODE_SYSCTL`.
  /// The value's width is not documented, so the caller reads into an
  /// 8-byte zeroed buffer and passes the length the kernel reported; any
  /// non-zero byte means "on" (byte order cannot change a zero test). An
  /// empty or over-long result is "no data".
  inline std::optional<bool> decodeDeveloperModeStatus(const unsigned char* bytes,
                                                       size_t length) noexcept {
    if (bytes == nullptr || length == 0 || length > 8) {
      return std::nullopt;
    }
    for (size_t i = 0; i < length; ++i) {
      if (bytes[i] != 0) {
        return true;
      }
    }
    return false;
  }

} // namespace margelo::nitro::rootjaildetect
