///
/// ProcParsers.hpp
///
/// Pure, side-effect-free parsing of Linux `/proc` text formats used by the
/// Android detection path. Every function takes already-read file content and
/// returns structured findings, so the parsing logic is deterministic and
/// unit-testable with fixture strings independently of any device.
///
/// File I/O (`readFileIfExists`) is the single impure entry point and is kept
/// here because every `/proc` consumer needs the same "open, read, swallow
/// errors" shape. It never turns an unreadable file into a detection.
///

#pragma once

#include <chrono>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace margelo::nitro::rootjaildetect {

  /// One positive finding from a `/proc` scan: which known pattern matched and
  /// the redacted line/path that matched it. `evidence` is only attached to the
  /// emitted `DetectionSignal` when the caller opted into `includeEvidence`.
  struct ProcFinding final {
    /// Signal id this finding maps to (a `SignalId::*` value).
    std::string_view signalId;
    /// Redacted snippet describing what was observed (e.g. a normalized path or
    /// matched token, never a raw sensitive value).
    std::string evidence;
  };

  /// Parsed fields from one Magisk-compatible `module.prop` file.
  struct MagiskModule final {
    std::string id;
    std::string name;
    std::string version;
    std::string author;
  };

  /// The property values used by the Android cross-checks. Keeping this value
  /// type platform-neutral makes the consistency rules fixture-testable.
  struct SystemAttributes final {
    std::string debuggable;
    std::string buildType;
    std::string secure;
    std::string verifiedBootState;
    std::string vbmetaDeviceState;
    std::string fingerprint;
    std::string buildTags;
    std::string magiskHide;
    std::string magiskDisable;
    std::string magiskDaemon;
    std::string magiskPfs;
  };

  /// Read an entire file into a string. Returns `std::nullopt` if the file
  /// cannot be opened or read. Never throws — callers treat absence as "no
  /// data", not as evidence of compromise. The overload without a deadline
  /// uses a generous default size cap for backwards compatibility.
  std::optional<std::string> readFileIfExists(std::string_view path) noexcept;

  /// Read a file with a bounded deadline and size cap. The deadline is polled
  /// between read chunks so a pathologically slow source cannot stall the
  /// entire detection pass. Excess bytes beyond `maxBytes` are discarded.
  std::optional<std::string> readFileIfExists(
    std::string_view path,
    std::chrono::steady_clock::time_point deadline,
    size_t maxBytes
  ) noexcept;

  /// Extract the app's own package name from `/proc/self/cmdline` content
  /// (argv[0] up to the first NUL, without any `:process` suffix). Returns an
  /// empty view when the content does not look like a package name.
  std::string_view ownPackageFromCmdline(std::string_view cmdlineContent) noexcept;

  /// Neutralize the app's own package name inside `/proc` content before it is
  /// token-scanned. Paths and mounts in the app's own namespace embed its
  /// package name (`/data/app/.../<package>-.../base.apk`, `/data/data/<package>`),
  /// so an app whose package happens to contain a detection token (for
  /// example `com.fridakahlo.gallery` or `com.megapatch.game`) would
  /// otherwise flag itself on every clean device. Returns `content` unchanged
  /// when no redaction is needed; otherwise returns a view into `storage`.
  std::string_view redactOwnPackage(std::string_view content, std::string_view packageName,
                                    std::string& storage) noexcept;

  /// Scan `/proc/self/maps` content for known Zygisk, LSPosed, Frida, and Riru
  /// library/path artifacts. Returns one finding per distinct signal id that
  /// matched (callers deduplicate further by id during scoring).
  std::vector<ProcFinding> scanMapsForHooks(std::string_view mapsContent) noexcept;

  /// Find a small cluster of executable anonymous mappings. A single anonymous
  /// executable region is common on ART/JIT devices and is deliberately ignored;
  /// this low-confidence heuristic requires at least two regions.
  std::vector<ProcFinding> parseMapsForAnonymousInjection(std::string_view mapsContent) noexcept;

  /// Alias with the scan naming used by the Android orchestrator.
  std::vector<ProcFinding> scanMapsForAnonymousInjection(std::string_view mapsContent) noexcept;

  /// Parse one or more newline-separated `module.prop` documents. Documents may
  /// be separated by a blank line, which is convenient for host-side fixtures.
  std::vector<MagiskModule> parseMagiskModulesProps(std::string_view propsContent) noexcept;

  /// Classify one parsed module manifest into hiding / integrity-spoofing /
  /// Zygisk-provider findings. Pure; at most one finding per signal id.
  /// Matching uses the module id (exact, case-insensitive) for evidence-backed
  /// ids plus legacy substring tokens over "<id> <name>".
  std::vector<ProcFinding> classifyMagiskModule(const MagiskModule& module) noexcept;

  /// Map custom-ROM system packages (returned by the Kotlin
  /// `getInstalledCustomRomPackages()` edge, which already enforces
  /// FLAG_SYSTEM) onto the existing provenance signals:
  ///   - any recognised package        -> `android.custom_rom`
  ///   - LineageOS platform packages   -> also `android.lineage`
  ///     (`lineageos.platform`, `org.lineageos.lineagesettings`,
  ///     `org.lineageos.lineageparts`; app-level `org.lineageos.*` packages are
  ///     reused by non-Lineage ROMs such as CalyxOS, so they do not imply it).
  /// Unrecognised names are ignored. Evidence lists up to three packages.
  std::vector<ProcFinding> classifyCustomRomPackages(
    const std::vector<std::string>& packages
  ) noexcept;

  /// One `ro.*` property's bionic serial, read via the runtime-resolved
  /// `__system_property_serial()` bionic symbol (unavailable pre-API 26).
  struct PropertySerialSample final {
    std::string name;
    uint32_t serial = 0;
  };

  /// Security-relevant `ro.*` properties that at least two of PlayIntegrityFork
  /// (osm0sis), Specter (dpejoh) and AlwaysStrong (Evokerr) rewrite with
  /// `resetprop`. Build-identity props (fingerprint, product.*, security_patch)
  /// are deliberately excluded: custom-ROM `vendor_init` `property_override()`
  /// rewrites those routinely.
  inline constexpr std::string_view READ_ONLY_PROPERTY_WATCHLIST[] = {
    "ro.debuggable",
    "ro.force.debuggable",
    "ro.secure",
    "ro.adb.secure",
    "ro.build.selinux",
    "ro.bootmode",
    "ro.is_ever_orange",
    "ro.secureboot.lockstate",
    "ro.warranty_bit",
    "ro.vendor.warranty_bit",
    "ro.vendor.boot.warranty_bit",
    "ro.boot.warranty_bit",
    "ro.boot.verifiedbootstate",
    "ro.boot.vbmeta.device_state",
    "ro.boot.vbmeta.digest",
    "ro.boot.flash.locked",
    "ro.boot.veritymode",
    "ro.boot.veritymode.managed",
    "ro.boot.verifiedbooterror",
    "ro.boot.verifyerrorpart",
    "ro.boot.selinux",
  };

  /// Detect `ro.*` properties whose bionic update counter is non-zero.
  ///
  /// bionic `SystemProperties::Update()` stores
  /// `(len << 24) | ((serial + 1) & 0xffffff)`, while `Add()` leaves the low 24
  /// bits at zero (except `prop_info::kLongFlag`, bit 16, for long values).
  /// AOSP init rejects updates to existing `ro.*` properties
  /// (`PROP_ERROR_READ_ONLY_PROPERTY`), so a non-zero counter means the value
  /// was rewritten outside init's write-once path (e.g. `resetprop`).
  /// Long-value properties, non-`ro.*` names, and the `0xFFFFFFFF` error
  /// sentinel are skipped. Returns at most one `android.props.ro_modified`
  /// finding whose evidence lists the modified property names.
  std::vector<ProcFinding> parseReadOnlyPropertySerials(
    const std::vector<PropertySerialSample>& samples
  ) noexcept;

  /// Parse the system-property cross-checks without touching Android APIs.
  std::vector<ProcFinding> parseSystemAttributeInconsistencies(
    const SystemAttributes& attributes
  ) noexcept;

  /// Convenience overload for fixture callers that model properties as a map.
  std::vector<ProcFinding> parseSystemAttributeInconsistencies(
    const std::map<std::string, std::string>& properties
  ) noexcept;

  /// Scan `/proc/self/mountinfo` and `/proc/self/mounts` content for Magisk /
  /// KernelSU / APatch overlay artifacts and suspicious bind mounts. Both
  /// inputs are optional (pass empty strings when a source was unavailable).
  std::vector<ProcFinding> scanMountsForRootArtifacts(
    std::string_view mountinfoContent,
    std::string_view mountsContent
  ) noexcept;

  /// Find a conservative multi-layer root-overlay candidate in mount metadata.
  std::vector<ProcFinding> scanMountsForMagiskChain(std::string_view mountinfoContent) noexcept;

  /// Find suspicious mount artifacts visible in the app namespace but absent
  /// from the initial namespace. Namespace identity is never a finding by
  /// itself; only known root-framework content that differs is reported.
  std::vector<ProcFinding> scanNamespaceOnlyMountArtifacts(
    std::string_view selfMountinfoContent,
    std::string_view initMountinfoContent
  ) noexcept;

  /// Detect the structural residue of unmount-style root hiding (Magisk
  /// DenyList and equivalents) in the app's own mount namespace. Fires when
  /// at least two *distinct* canonical system partitions are mounted as
  /// `tmpfs`, regardless of mount source: old MagiskHide left tmpfs
  /// "stoppers", and incomplete modern cleanups (EBUSY, forks, third-party
  /// unmount modules) leave the same shape with randomized sources. A
  /// correctly functioning modern Magisk v24+ `revert_unmount()` removes
  /// every framework mount, so this signal is an expected no-fire there —
  /// it is NOT DenyList-proof and ships at LOW/hypothesis weight pending
  /// on-device measurement. Surviving magisk tokens on any line only enrich
  /// the evidence (`;residual-magisk-artifacts`) and never fire on their own;
  /// visible artifacts are the explicit-mount signal's domain. The
  /// >=2-distinct-paths exact-match gate is the false-positive guard against
  /// legitimate scoped-storage / work-profile tmpfs mounts (which live
  /// outside the six-path allowlist).
  std::vector<ProcFinding> scanDenyListUnmountFingerprint(
    std::string_view selfMountinfoContent
  ) noexcept;

  /// Detect an `overlay`/`overlayfs` super-block mounted over an exact
  /// canonical system-partition root (`/system`, `/vendor`, `/product`,
  /// `/system_ext`, `/odm`, `/oem`) — `adb remount` on an unlocked bootloader,
  /// a GSI/DSU install, or a systemless-overlay root setup. Not
  /// "never stock": stock Xiaomi HyperOS/MIUI ships OEM resource-layering
  /// overlays backed by `/mnt/vendor/mi_ext` and `/product/pangu`, so (1)
  /// subpath mountpoints (`/system/app`, ...) never fire by design, and (2)
  /// overlays whose every lowerdir/upperdir/workdir component carries a known
  /// OEM backing prefix are suppressed. When backing directories are
  /// user-writable (`/data`, `/storage`, `/sdcard`) the evidence is flagged
  /// `;user-writable-backing` (meta-module / overlayfs-module root class).
  /// Severity is MEDIUM ("modified environment", not root proof); weight 10
  /// until on-device measurement signs off. Evidence paths are deduplicated.
  std::vector<ProcFinding> scanMountsForOverlayFs(std::string_view mountinfoContent) noexcept;

  /// Parse `TracerPid:` from `/proc/self/status` content. Returns `std::nullopt`
  /// when the field is absent or unparseable. A nonzero value means a tracer is
  /// attached; this is reported as an informational signal, not as compromise.
  std::optional<int> parseTracerPid(std::string_view statusContent) noexcept;

  /// Parse the contents of `/sys/fs/selinux/enforce`. Returns `std::nullopt`
  /// when the file is absent or unparseable, `false` when SELinux is in
  /// permissive/disabled mode, and `true` when enforcing.
  std::optional<bool> parseSelinuxEnforce(std::string_view enforceContent) noexcept;

} // namespace margelo::nitro::rootjaildetect
