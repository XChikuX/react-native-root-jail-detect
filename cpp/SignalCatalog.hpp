///
/// SignalCatalog.hpp
///
/// Public, stable signal identifiers and their default severity/score weights.
///
/// Signal ids are part of the public contract: callers and backends use them to
/// reason about which checks fired, so an id must never be renamed or reused for
/// a different meaning once published. New checks add new ids; changing the
/// weight or severity of an existing id is allowed (it is a tuning change), but
/// repurposing an id is a breaking change that requires a version bump.
///
/// Weights mirror the Signal Catalog in `README.md` and are intentionally conservative
/// to keep false-positive risk low on stock/custom-ROM devices. See the security
/// implementation guidelines in `CLAUDE.md` before adding a new signal.
///

#pragma once

#if defined(ROOTJAILDETECT_HOST_TEST)
namespace margelo::nitro::rootjaildetect {
  enum class Platform { ANDROID, IOS };
  enum class Severity { LOW, MEDIUM, HIGH };
  enum class SignalCategory {
    FILESYSTEM, SANDBOX, MOUNT, PROCESS, INJECTION, HOOK, PROPERTY,
    PACKAGE, SIGNATURE, DEBUGGER,
  };
}
#else
#include "Platform.hpp"
#include "Severity.hpp"
#include "SignalCategory.hpp"
#endif

#include <cstddef>
#include <optional>
#include <string>
#include <string_view>

namespace margelo::nitro::rootjaildetect {

  // Stable signal ids. Grouped by platform and severity for readability, but the
  // only thing that matters to consumers is the string value.
  namespace SignalId {
    // ---- Android: high severity ----
    /// Magisk/KernelSU/APatch overlay or artifact visible in mount metadata.
    inline constexpr std::string_view ANDROID_MOUNT_MAGISK = "android.mount.magisk";
    /// Zygisk library mapped into process memory.
    inline constexpr std::string_view ANDROID_MAPS_ZYGISK = "android.maps.zygisk";
    /// LSPosed/Xposed module library mapped into process memory.
    inline constexpr std::string_view ANDROID_MAPS_LSPOSED = "android.maps.lsposed";
    /// Frida agent library or thread artifact mapped into process memory.
    inline constexpr std::string_view ANDROID_MAPS_FRIDA = "android.maps.frida";
    /// Riru framework library mapped into process memory.
    inline constexpr std::string_view ANDROID_MAPS_RIRU = "android.maps.riru";
    /// SELinux not in enforcing mode on a production device.
    inline constexpr std::string_view ANDROID_SELINUX_PERMISSIVE = "android.selinux.permissive";

    // ---- Android: medium severity ----
    /// Root-manager data/application directory is accessible.
    inline constexpr std::string_view ANDROID_ROOT_MANAGER_DIR = "android.root_manager.dir";
    /// Verified boot reports an unlocked/orange state.
    inline constexpr std::string_view ANDROID_BOOTLOADER_UNLOCKED = "android.bootloader.unlocked";
    /// Strong emulator indicators across multiple vectors.
    inline constexpr std::string_view ANDROID_EMULATOR = "android.emulator";

    // ---- Android: low severity ----
    /// `su` binary found at a conventional location.
    inline constexpr std::string_view ANDROID_SU_BINARY = "android.su.binary";
    /// `ro.build.tags` reports `test-keys`.
    inline constexpr std::string_view ANDROID_BUILD_TEST_KEYS = "android.build.test_keys";
    /// `ro.debuggable` is set (userdebug/eng build or hidden by Shamiko).
    inline constexpr std::string_view ANDROID_DEBUG_BUILD = "android.build.debuggable";
    /// `service.adb.root` is set (development build or hidden by Shamiko).
    inline constexpr std::string_view ANDROID_ADB_ROOT = "android.build.adb_root";
    /// `ro.secure` is `0` (development build or hidden by Shamiko).
    inline constexpr std::string_view ANDROID_RO_SECURE_ZERO = "android.build.ro_secure_zero";
    /// Hidden overlay/bind-mount content surfaced through namespace comparison.
    inline constexpr std::string_view ANDROID_MOUNT_OVERLAY = "android.mount.overlay";
    /// The Android installer of record is explicitly not Google Play. This is
    /// an unmeasured local store-origin heuristic, not cryptographic
    /// attestation, and must not independently mark a device compromised.
    inline constexpr std::string_view ANDROID_INSTALL_ORIGIN_OTHER = "android.install.origin.other";

    // ---- Android: high severity (runtime instrumentation) ----
    /// Frida or other instrumentation artifact in the process command line.
    inline constexpr std::string_view ANDROID_CMDLINE_INSTRUMENTATION = "android.cmdline.instrumentation";
    /// Local instrumentation socket exposed by the current process namespace.
    inline constexpr std::string_view ANDROID_SOCKET_INSTRUMENTATION = "android.socket.instrumentation";
    /// Frida server listening on the default loopback port (27042).
    inline constexpr std::string_view ANDROID_NETWORK_FRIDA = "android.network.frida";
    /// SSH server listening on loopback ( Jailbroken iOS / some Android setups).
    inline constexpr std::string_view ANDROID_NETWORK_SSH = "android.network.ssh";
    /// ADB daemon listening on loopback (emulator or rare TCP-mode adbd).
    inline constexpr std::string_view ANDROID_NETWORK_ADB = "android.network.adb";

    // ---- iOS network ----
    /// Frida server listening on the default loopback port (27042).
    inline constexpr std::string_view IOS_NETWORK_FRIDA = "ios.network.frida";
    /// SSH server listening on loopback (ports 22 or 44).
    inline constexpr std::string_view IOS_NETWORK_SSH = "ios.network.ssh";

    // ---- Android: informational ----
    /// `TracerPid` in `/proc/self/status` is nonzero.
    inline constexpr std::string_view ANDROID_DEBUGGER_TRACERPID = "android.debugger.tracerpid";

    // ---- Check availability (informational) ----
    /// The maps-based runtime scan could not complete within the time budget.
    inline constexpr std::string_view ANDROID_CHECK_MAPS = "android.check.maps";
    /// The mount metadata scan could not complete within the time budget.
    inline constexpr std::string_view ANDROID_CHECK_MOUNTS = "android.check.mounts";
    /// The SELinux state check could not complete within the time budget.
    inline constexpr std::string_view ANDROID_CHECK_SELINUX = "android.check.selinux";
    /// The root path probe could not complete within the time budget.
    inline constexpr std::string_view ANDROID_CHECK_ROOT_PATHS = "android.check.root_paths";
    /// The Android property probe could not complete within the time budget.
    inline constexpr std::string_view ANDROID_CHECK_PROPERTIES = "android.check.properties";
    /// The debugger state check could not complete within the time budget.
    inline constexpr std::string_view ANDROID_CHECK_DEBUGGER = "android.check.debugger";
    /// The runtime instrumentation probe could not complete within the time budget.
    inline constexpr std::string_view ANDROID_CHECK_RUNTIME = "android.check.runtime";
    /// The jailbreak artifact probe could not complete within the time budget.
    inline constexpr std::string_view IOS_CHECK_JAILBREAK = "ios.check.jailbreak";
    /// The dyld image scan could not complete within the time budget.
    inline constexpr std::string_view IOS_CHECK_DYLD = "ios.check.dyld";
    /// The iOS debugger check could not complete within the time budget.
    inline constexpr std::string_view IOS_CHECK_DEBUGGER = "ios.check.debugger";

    // ---- iOS: high severity ----
    /// Suspicious injection/hook library loaded (MobileSubstrate, Substitute,
    /// Frida, libhooker, newer injection frameworks).
    inline constexpr std::string_view IOS_DYLD_HOOK = "ios.dyld.hook";

    // ---- iOS: medium severity ----
    /// Classic jailbreak artifact path or directory is accessible.
    inline constexpr std::string_view IOS_JAILBREAK_ARTIFACT = "ios.jailbreak.artifact";
    /// Rootless jailbreak bootstrap prefix is present (Dopamine, palera1n, etc.).
    /// Detected via the `/var/jb` symlink (the same link as `/private/var/jb`);
    /// a dangling symlink counts too (bootstrap laid down, jailbreak off).
    inline constexpr std::string_view IOS_JAILBREAK_ROOTLESS = "ios.jailbreak.rootless";
    /// Package tooling is installed under the rootless bootstrap
    /// (`Sileo.app`, `Zebra.app`, `dpkg`). Independent corroboration of the
    /// bootstrap link, not a re-count of it; tweak loaders are already
    /// rootless artifact evidence and are excluded here.
    inline constexpr std::string_view IOS_JAILBREAK_BOOTSTRAP_PACKAGES =
      "ios.jailbreak.bootstrap_packages";
    /// The system volume is mounted writable — a rootful jailbreak or an
    /// otherwise modified root filesystem. Stock and rootless iOS are ro.
    /// Hypothesis until fakefs/bindfs mount flags are measured on-device.
    inline constexpr std::string_view IOS_JAILBREAK_ROOTFS_WRITABLE =
      "ios.jailbreak.rootfs_writable";
    /// Preboot bootstrap residue: `dopamine-<6 chars>` or legacy `jb-<6 chars>`
    /// under `/private/preboot/<boot-manifest-hash>`, or a known rootless marker
    /// inside a preboot `procursus` directory. Hypothesis weight: sandbox
    /// reachability of `/private/preboot` is not yet measured, and Hide
    /// Jailbreak deliberately removes `/var/jb` while leaving this residue.
    inline constexpr std::string_view IOS_JAILBREAK_PREBOOT_RESIDUE =
      "ios.jailbreak.preboot_residue";
    /// Dopamine profile marker: `/var/jb/.installed_dopamine` or a `/var/jb`
    /// symlink target under `dopamine-<UUID>`. Source-verified; other
    /// jailbreaks sometimes create the marker too, so the target is preferred
    /// for attribution.
    inline constexpr std::string_view IOS_JAILBREAK_DOPAMINE = "ios.jailbreak.dopamine";
    /// palera1n profile marker: `.installed_palera1n` or
    /// `.palecursus_strapped` at the jailbreak root (Zebra `Device.swift`).
    inline constexpr std::string_view IOS_JAILBREAK_PALERA1N = "ios.jailbreak.palera1n";
    /// TrollStore sideloading marker: `_TrollStore` / `_TrollStoreLite` at the
    /// running app's container root, `.TrollStorePersistenceHelper` in its
    /// bundle, or `/Applications/TrollStorePersistenceHelper.app`. TrollStore
    /// also hijacks `apple-magnifier://`, so URL schemes are deliberately NOT
    /// probed. It is a sideloading tool, not a jailbreak — a separate signal.
    /// `/Applications/TrollHelper.app` is a classic jailbreak artifact (the
    /// documented iOS 14 jailbroken-device helper), not a sideload marker.
    inline constexpr std::string_view IOS_SIDeload_TROLLSTORE = "ios.sideload.trollstore";
    /// One or more jailbreak-store URL schemes responded to `canOpenURL`.
    inline constexpr std::string_view IOS_URLSCHEME_JAILBREAK_STORE = "ios.urlscheme.jailbreak_store";
    /// The app is running in the iOS simulator.
    inline constexpr std::string_view IOS_SIMULATOR = "ios.simulator";

    // ---- iOS availability ---
    /// The URL-scheme check could not complete within the time budget.
    inline constexpr std::string_view IOS_CHECK_URLSCHEME = "ios.check.urlscheme";
    /// The sandbox write test could not complete within the time budget.
    inline constexpr std::string_view IOS_CHECK_SANDBOX = "ios.check.sandbox";
    /// The Developer Mode status could not be read on iOS 16+ (the sysctl is
    /// denied by the app sandbox or absent). No data, never a detection.
    inline constexpr std::string_view IOS_CHECK_DEVELOPER_MODE = "ios.check.developer_mode";

    // ---- iOS: posture hint ----
    /// iOS 16+ Developer Mode is on, read from the AMFI sysctl
    /// `security.mac.amfi.developer_mode_status` (non-zero = on). Apple
    /// documents no API for this; the name and its meaning come from public
    /// reverse engineering of the Predator implant (Jamf Threat Labs / Google
    /// GTIG). Whether an App Store app's sandbox may read it is unmeasured,
    /// so a failed read reports `ios.check.developer_mode` instead.
    inline constexpr std::string_view IOS_SETTINGS_DEVELOPER_MODE = "ios.settings.developer_mode";

    // ---- iOS: high severity (sandbox escape) ----
    /// Sandbox write succeeded (writing outside app sandbox).
    inline constexpr std::string_view IOS_SANDBOX_WRITE = "ios.sandbox.write";

    // ---- iOS: informational ----
    /// `sysctl` reports P_TRACED for this process.
    inline constexpr std::string_view IOS_DEBUGGER_SYSCTL = "ios.debugger.sysctl";

    // ---- Android: sandbox escape ----
    /// The sandbox write test could not complete within the time budget.
    inline constexpr std::string_view ANDROID_CHECK_SANDBOX = "android.check.sandbox";
    /// Sandbox write succeeded (writing to system directory).
    inline constexpr std::string_view ANDROID_SANDBOX_WRITE = "android.sandbox.write";

    // ---- Android: package enumeration ----
    /// Root package detected via PackageManager enumeration.
    inline constexpr std::string_view ANDROID_PACKAGE_MANAGER_ROOT = "android.package_manager.root";
    /// A Magisk module directory was readable and contained module metadata.
    inline constexpr std::string_view ANDROID_MODULES_MAGISK = "android.modules.magisk";
    /// A hiding-oriented module was found in the readable module tree.
    inline constexpr std::string_view ANDROID_MODULES_HIDING = "android.modules.hiding";
    /// A spoofing/integrity-oriented module was found in the readable module tree.
    inline constexpr std::string_view ANDROID_MODULES_SPOOFING = "android.modules.spoofing";
    /// A Magisk persistence script was found below `/system/addon.d`.
    inline constexpr std::string_view ANDROID_ADDON_D_MAGISK = "android.addon_d.magisk";
    /// The conventional Android recovery installation script is present.
    inline constexpr std::string_view ANDROID_INSTALL_RECOVERY = "android.install_recovery";
    /// The app can write the system hosts file.
    inline constexpr std::string_view ANDROID_HOSTS_WRITABLE = "android.hosts.writable";
    /// A custom ROM marker was found in Android properties.
    inline constexpr std::string_view ANDROID_CUSTOM_ROM = "android.custom_rom";
    /// LineageOS markers were found in Android properties.
    inline constexpr std::string_view ANDROID_LINEAGE = "android.lineage";
    /// An LSPosed cache or module marker is accessible.
    inline constexpr std::string_view ANDROID_LSPOSED_CACHE = "android.lsposed.cache";
    /// Multiple executable anonymous mappings form a low-confidence injection candidate.
    inline constexpr std::string_view ANDROID_MAPS_ANON_INJECTION = "android.maps.anon_injection";
    /// Android property values disagree in a debuggable/build-type combination.
    inline constexpr std::string_view ANDROID_PROPS_INCONSISTENT_DEBUGGABLE = "android.props.inconsistent_debuggable";
    /// Verified boot properties disagree.
    inline constexpr std::string_view ANDROID_PROPS_INCONSISTENT_VERIFIEDBOOT = "android.props.inconsistent_verifiedboot";
    /// Fingerprint and build tags/type disagree.
    inline constexpr std::string_view ANDROID_PROPS_INCONSISTENT_FINGERPRINT = "android.props.inconsistent_fingerprint";
    /// A Magisk-specific property leaked through property hiding.
    inline constexpr std::string_view ANDROID_MAGISK_DISABLE_PROP = "android.magisk.disable_prop";
    /// A known hiding package was found via PackageManager.
    inline constexpr std::string_view ANDROID_PACKAGE_MANAGER_HMA = "android.package_manager.hma";
    /// A risky, non-root package was found via PackageManager.
    inline constexpr std::string_view ANDROID_PACKAGE_MANAGER_RISKY = "android.package_manager.risky";
    /// The module-tree probe could not be completed or was not readable.
    inline constexpr std::string_view ANDROID_CHECK_MODULES = "android.check.modules";
    /// Candidate official Magisk Zygisk marker.
    inline constexpr std::string_view ANDROID_ZYGISK_VARIANT_OFFICIAL = "android.zygisk.variant.official";
    /// Candidate Zygisk Assistant marker.
    inline constexpr std::string_view ANDROID_ZYGISK_VARIANT_ASSISTANT = "android.zygisk.variant.assistant";
    /// Candidate Zygisk Next marker.
    inline constexpr std::string_view ANDROID_ZYGISK_VARIANT_NEXT = "android.zygisk.variant.next";
    /// Candidate ReZygisk marker.
    inline constexpr std::string_view ANDROID_ZYGISK_VARIANT_REZYGISK = "android.zygisk.variant.rezygisk";
    /// A write to a normally immutable system directory succeeded.
    inline constexpr std::string_view ANDROID_SANDBOX_WRITE_SYSTEM_DIR = "android.sandbox.write.system_dir";
    /// `which su` returned an executable path.
    inline constexpr std::string_view ANDROID_CMDLINE_SU_EXEC = "android.cmdline.su_exec";
    /// `which magisk` returned an executable path.
    inline constexpr std::string_view ANDROID_CMDLINE_MAGISK_EXEC = "android.cmdline.magisk_exec";
    /// The process PATH contains a candidate Magisk-injected directory.
    inline constexpr std::string_view ANDROID_ENV_PATH_MAGISK = "android.env.path_magisk";
    /// Mount metadata contains a conservative multi-layer root overlay candidate.
    inline constexpr std::string_view ANDROID_MOUNT_MAGISK_CHAIN = "android.mount.magisk_chain";
    /// App mount namespace shows the structural residue of unmount-style root
    /// hiding: >= 2 distinct canonical system partitions mounted as `tmpfs`,
    /// regardless of mount source. A correctly functioning modern Magisk v24+
    /// DenyList removes every framework mount, so this is an expected no-fire
    /// there (legacy MagiskHide, forks, unmount modules, and partial cleanups
    /// are the realistic true positives). Hypothesis-weight signal; surviving
    /// magisk tokens only enrich the evidence (`;residual-magisk-artifacts`).
    inline constexpr std::string_view ANDROID_MOUNT_DENYLIST_UNMOUNT =
      "android.mount.denylist_unmount";
    /// An `overlay`/`overlayfs` super-block mounted over an exact canonical
    /// system-partition root — indicates `adb remount` (unlocked bootloader),
    /// GSI/DSU installs, or a systemless-overlay root setup. Stock Xiaomi
    /// HyperOS/MIUI OEM resource layering is excluded by design (subpath
    /// mounts never fire; fully OEM-backed overlays are suppressed).
    inline constexpr std::string_view ANDROID_MOUNT_OVERLAYFS =
      "android.mount.overlayfs";
    /// A watched security-relevant `ro.*` property carries a non-zero bionic
    /// update counter in its serial — the trace `resetprop` leaves when it
    /// rewrites a write-once property. Hypothesis-weight: custom-ROM
    /// `vendor_init` `property_override()` is a known non-root source, and
    /// Zygisk Assistant's `doMrProp` deliberately erases this trace.
    inline constexpr std::string_view ANDROID_PROPS_RO_MODIFIED =
      "android.props.ro_modified";
    /// Developer options are switched on
    /// (`Settings.Global.DEVELOPMENT_SETTINGS_ENABLED`). Common on ordinary
    /// enthusiast devices, so it is a low-weight posture hint, not compromise.
    inline constexpr std::string_view ANDROID_SETTINGS_DEVELOPER_OPTIONS =
      "android.settings.developer_options";
    /// The app runs outside the device owner's main profile in a way typical
    /// of app cloning or isolation: an OEM parallel-apps / clone profile,
    /// Island/Insular/Shelter, a secondary user, or (before API 33) any
    /// non-system user that is not a work profile. Work profiles never fire.
    /// Classified by `isScoredNonPrimaryProfile()` in `UserProfileResolver.hpp`.
    inline constexpr std::string_view ANDROID_PROFILE_NON_PRIMARY =
      "android.profile.non_primary";
    /// Composite: developer options on AND a cloned/isolated/secondary
    /// profile AND an explicit non-Google-Play installer, all in one pass.
    /// Each input is weak alone; together they describe a sideloaded app
    /// running in a parallel copy on a developer-configured device. Weighted
    /// so the full triple reaches the default `minScore` (40); any two inputs
    /// stay well below it. Derived by `CompositeSignals.hpp`.
    inline constexpr std::string_view ANDROID_COMPOSITE_DEV_CLONE_SIDELOAD =
      "android.composite.dev_clone_sideload";
  } // namespace SignalId

  // Basic compile-time string obfuscation for sensitive literals.
  // Uses a simple XOR with a compile-time key so literals don't appear
  // in plain text in the binary. Not a strong protection, but raises the bar
  // for casual static inspection.
  template <size_t N>
  struct ObfuscatedString {
    // Not constexpr: the lazy per-instance decryption cache (a std::string)
    // cannot be a member of a literal type.
    explicit ObfuscatedString(const char (&str)[N])
        : size(N - 1) {
      for (size_t i = 0; i < size; ++i) {
        data[i] = str[i] ^ key(i);
      }
    }

    [[nodiscard]] std::string decrypt() const noexcept {
      std::string result;
      result.reserve(size);
      for (size_t i = 0; i < size; ++i) {
        result.push_back(data[i] ^ key(i));
      }
      return result;
    }

    const char* c_str() const noexcept {
      // Per-instance cache. A function-local `static` here would be shared by
      // every instance with the same template size N, so two different
      // same-length strings would alias one cache and return the wrong value.
      if (cached_.empty() && size > 0) {
        cached_ = decrypt();
      }
      return cached_.c_str();
    }

   private:
    static constexpr unsigned char key(size_t i) noexcept {
      // Simple per-position key derived from a fixed seed.
      return static_cast<unsigned char>(0x5A + (i * 0x17) ^ (i >> 2));
    }

    char data[N - 1];
    size_t size;
    mutable std::string cached_;
  };

  /// Default weight, severity, category, and reliability for a signal id. The
  /// weight is the value this signal contributes to the aggregated risk score
  /// before clamping to 100; reliability is a 0-1 hint for backend policy.
  struct SignalSpec final {
    std::string_view id;
    Severity severity;
    SignalCategory category;
    double score;
    double reliability;
  };

  /// Look up the default {@link SignalSpec} for an id. Returns `std::nullopt`
  /// for unknown ids so callers cannot accidentally invent weights for ids that
  /// are not part of the public catalog.
  std::optional<SignalSpec> lookupSignal(std::string_view id) noexcept;

  /// Derive the platform prefix from a signal id (e.g. `android.maps.zygisk`
  /// -> Platform::ANDROID). Unpublished ids fall back to ANDROID so the result
  /// stays well-formed without inventing metadata.
  Platform platformForSignal(std::string_view id) noexcept;

} // namespace margelo::nitro::rootjaildetect
