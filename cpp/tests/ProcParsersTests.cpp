///
/// ProcParsersTests.cpp
///
/// Host-side fixture suite for the pure `/proc` parsers. Compiled by
/// `bun run native-test` with `-DROOTJAILDETECT_HOST_TEST`, which swaps the
/// nitrogen-generated enums for shape-agreeing stand-ins (see
/// `SignalCatalog.hpp` / `Scoring.hpp`). This file owns `main()` and delegates
/// the larger sub-suites:
///   - `runDenyListFingerprintTests()` (DenyListFingerprintTests.cpp)
///   - `runOverlayFsTests()`          (OverlayFsTests.cpp)
///   - `runMountCorpusTests()`        (MountCorpusTests.cpp)
///   - `runIOSMatcherTests()`         (IOSMatcherTests.cpp)
///   - `runScoringTests()`            (ScoringTests.cpp)
///   - `runPropertySerialTests()`     (PropertySerialTests.cpp)
///   - `runUserProfileResolverTests()` (UserProfileResolverTests.cpp)
///   - `runCompositeSignalsTests()`   (CompositeSignalsTests.cpp)
///

#include "ProcParsers.hpp"
#include "SignalCatalog.hpp"

#include <cassert>
#include <string_view>

using namespace margelo::nitro::rootjaildetect;

// Forward declarations from sibling test suites. Each suite owns a single
// `run*Tests()` entry point; this file is the single `main()` owner so the
// link step does not see duplicate symbols.
void runDenyListFingerprintTests();
void runOverlayFsTests();
void runMountCorpusTests();
void runScoringTests();
void runIOSMatcherTests();
void runInstallOriginResolverTests();
void runPropertySerialTests();
void runUserProfileResolverTests();
void runCompositeSignalsTests();

int main() {
  // ---- `/proc/self/maps`: hook artifacts ----------------------------------
  {
    constexpr std::string_view maps =
      "1000-2000 r-xp 00000000 00:00 0\n"
      "3000-4000 r-xp 00000000 00:00 0\n"
      "5000-6000 r--p 00000000 00:00 0 /system/lib64/libzygisk.so\n";
    const auto anonymous = parseMapsForAnonymousInjection(maps);
    assert(anonymous.size() == 1);
    assert(anonymous.front().signalId == SignalId::ANDROID_MAPS_ANON_INJECTION);
    assert(scanMapsForHooks(maps).front().signalId == SignalId::ANDROID_MAPS_ZYGISK);
  }

  // Named anonymous regions (ART JIT, libc malloc) are normal on stock ART
  // and must NOT trip the anon-injection heuristic.
  {
    constexpr std::string_view stockArtMaps =
      "1000-2000 r-xp 00000000 00:00 0 [anon:dalvik-jit-code-cache]\n"
      "3000-4000 r-xp 00000000 00:00 0 [anon:dalvik-jit-code-cache]\n";
    assert(parseMapsForAnonymousInjection(stockArtMaps).empty());
  }

  // Each hook family maps to its own signal id.
  {
    constexpr std::string_view fridaMaps =
      "1000-2000 r-xp 00000000 00:00 0 /data/local/tmp/frida-agent.so\n";
    assert(scanMapsForHooks(fridaMaps).front().signalId == SignalId::ANDROID_MAPS_FRIDA);
  }
  {
    constexpr std::string_view lsposedMaps =
      "1000-2000 r-xp 00000000 00:00 0 /data/adb/modules/lsposed/lib64/liblsposed.so\n";
    assert(scanMapsForHooks(lsposedMaps).front().signalId == SignalId::ANDROID_MAPS_LSPOSED);
  }
  {
    constexpr std::string_view xposedMaps =
      "1000-2000 r-xp 00000000 00:00 0 /system/lib64/libxposed_art.so\n";
    assert(scanMapsForHooks(xposedMaps).front().signalId == SignalId::ANDROID_MAPS_LSPOSED);
  }
  {
    constexpr std::string_view riruMaps =
      "1000-2000 r-xp 00000000 00:00 0 /data/adb/riru/lib64/libriru.so\n";
    assert(scanMapsForHooks(riruMaps).front().signalId == SignalId::ANDROID_MAPS_RIRU);
  }

  // Multiple tokens for the same hook family deduplicate to one finding.
  {
    constexpr std::string_view multiZygiskMaps =
      "1000-2000 r-xp 00000000 00:00 0 /system/lib64/libzygisk.so\n"
      "3000-4000 r-xp 00000000 00:00 0 /system/lib64/magisk-zisk.so\n"
      "5000-6000 r-xp 00000000 00:00 0 /system/lib64/libzygisk_x.so\n";
    const auto findings = scanMapsForHooks(multiZygiskMaps);
    assert(findings.size() == 1);
    assert(findings.front().signalId == SignalId::ANDROID_MAPS_ZYGISK);
  }

  // Clean maps and empty input produce nothing.
  {
    constexpr std::string_view cleanMaps =
      "1000-2000 r-xp 00000000 00:00 0 /system/lib64/libc.so\n"
      "3000-4000 r-xp 00000000 00:00 0 /system/lib64/libart.so\n";
    assert(scanMapsForHooks(cleanMaps).empty());
    assert(scanMapsForHooks("").empty());
  }

  // ---- `/proc/self/maps`: anonymous-executable injection ------------------
  // A single executable anonymous VMA is ignored (ART/JIT produces one on
  // stock devices); a cluster of two fires.
  {
    constexpr std::string_view singleAnon =
      "1000-2000 r-xp 00000000 00:00 0\n";
    assert(parseMapsForAnonymousInjection(singleAnon).empty());
  }
  {
    constexpr std::string_view clusterAnon =
      "1000-2000 r-xp 00000000 00:00 0\n"
      "3000-4000 r-xp 00000000 00:00 0\n";
    const auto findings = parseMapsForAnonymousInjection(clusterAnon);
    assert(findings.size() == 1);
    assert(findings.front().signalId == SignalId::ANDROID_MAPS_ANON_INJECTION);
  }
  assert(parseMapsForAnonymousInjection("").empty());

  // ---- Mount metadata: root artifacts -------------------------------------
  {
    constexpr std::string_view mountinfo =
      "1 1 0:1 / /system rw,relatime - tmpfs magisk rw\n";
    const auto findings = scanMountsForRootArtifacts(mountinfo, "");
    assert(findings.size() == 1);
    assert(findings.front().signalId == SignalId::ANDROID_MOUNT_MAGISK);
  }
  // kernelsu / apatch / `/data/adb` share the `ANDROID_MOUNT_MAGISK` signal id
  // by design and deduplicate against an already-seen magisk token.
  {
    constexpr std::string_view mountinfo =
      "1 1 0:1 / /system rw - tmpfs magisk rw\n"
      "2 1 0:2 / /vendor rw - overlay kernelsu rw\n"
      "3 1 0:3 / /product rw - tmpfs apatch rw\n"
      "4 1 0:4 / /data/adb rw - ext4 /dev/block/dm-1\n";
    const auto findings = scanMountsForRootArtifacts(mountinfo, "");
    assert(findings.size() == 1);
    assert(findings.front().signalId == SignalId::ANDROID_MOUNT_MAGISK);
  }
  // The `/proc/self/mounts` input is scanned too, and findings deduplicate
  // across both inputs.
  {
    constexpr std::string_view mounts =
      "/dev/block/dm-0 /system ext4 rw 0 0\n"
      "magisk /debug_ramdisk tmpfs rw 0 0\n";
    const auto findings = scanMountsForRootArtifacts("", mounts);
    assert(findings.size() == 1);
    assert(findings.front().signalId == SignalId::ANDROID_MOUNT_MAGISK);
  }
  {
    constexpr std::string_view mountinfo =
      "1 1 0:1 / /system rw - tmpfs magisk rw\n";
    constexpr std::string_view mounts =
      "magisk /debug_ramdisk tmpfs rw 0 0\n";
    const auto findings = scanMountsForRootArtifacts(mountinfo, mounts);
    assert(findings.size() == 1);
  }
  {
    constexpr std::string_view clean =
      "1 1 0:1 / /system rw,relatime - ext4 /dev/block/dm-0\n";
    assert(scanMountsForRootArtifacts(clean, "").empty());
    assert(scanMountsForRootArtifacts("", "").empty());
  }

  // KernelSU metamodule mounts use the exact source "KSU" (KernelSU
  // website/docs/guide/metamodule.md). Matched on the source field only.
  {
    constexpr std::string_view mountinfo =
      "36 30 0:40 / /system/bin ro,relatime shared:5 - overlay KSU "
      "ro,lowerdir=/mnt/modules/a:/system/bin\n";
    const auto findings = scanMountsForRootArtifacts(mountinfo, "");
    assert(findings.size() == 1);
    assert(findings.front().signalId == SignalId::ANDROID_MOUNT_MAGISK);
    assert(findings.front().evidence == "kernelsu-mount-source");
  }
  {
    constexpr std::string_view mounts = "KSU /system/bin overlay ro,relatime 0 0\n";
    const auto findings = scanMountsForRootArtifacts("", mounts);
    assert(findings.size() == 1);
    assert(findings.front().evidence == "kernelsu-mount-source");
  }
  // Deduplicates with an explicit token already seen (one signal total).
  {
    constexpr std::string_view mountinfo =
      "1 1 0:1 / /system rw - tmpfs magisk rw\n"
      "2 1 0:2 / /vendor/bin rw - overlay KSU rw\n";
    assert(scanMountsForRootArtifacts(mountinfo, "").size() == 1);
  }
  // Not matched: "KSU" outside the source field, or as a longer source name.
  {
    constexpr std::string_view mountinfo =
      "1 1 0:1 / /KSU rw - ext4 /dev/block/dm-0\n"
      "2 1 0:2 / /mnt/x rw - tmpfs KSUX rw\n"
      "3 1 0:3 / /mnt/y rw - tmpfs tmpfs rw,KSU\n";
    assert(scanMountsForRootArtifacts(mountinfo, "").empty());
    constexpr std::string_view mounts = "/dev/block/KSU /mnt/z ext4 rw 0 0\n";
    assert(scanMountsForRootArtifacts("", mounts).empty());
  }

  // ---- Mount metadata: Magisk chain ---------------------------------------
  // The chain heuristic requires >= 3 suspicious layers.
  {
    constexpr std::string_view twoLayers =
      "1 1 0:1 / /system rw - overlay overlay\n"
      "2 1 0:2 / /debug_ramdisk rw - magisk magisk\n";
    assert(scanMountsForMagiskChain(twoLayers).empty());
  }
  {
    constexpr std::string_view threeLayers =
      "1 1 0:1 / /system rw - overlay overlay\n"
      "2 1 0:2 / /debug_ramdisk rw - magisk magisk\n"
      "3 1 0:3 / /sbin rw - magisk magisk\n";
    const auto findings = scanMountsForMagiskChain(threeLayers);
    assert(findings.size() == 1);
    assert(findings.front().signalId == SignalId::ANDROID_MOUNT_MAGISK_CHAIN);
    assert(findings.front().evidence == "layered-suspicious-mounts=3");
  }
  // Token matching is case-insensitive.
  {
    constexpr std::string_view upperLayers =
      "1 1 0:1 / /system rw - MAGISK MAGISK\n"
      "2 1 0:2 / /debug_ramdisk rw - MAGISK MAGISK\n"
      "3 1 0:3 / /sbin rw - MAGISK MAGISK\n";
    assert(scanMountsForMagiskChain(upperLayers).size() == 1);
  }
  assert(scanMountsForMagiskChain("").empty());

  // ---- Mount metadata: namespace-only artifacts ---------------------------
  // Known root tokens visible in the app namespace but absent from init's are
  // reported under `ANDROID_MOUNT_OVERLAY`; shared tokens are not.
  {
    constexpr std::string_view self =
      "1 1 0:1 / /debug_ramdisk rw - tmpfs magisk rw\n";
    constexpr std::string_view init =
      "1 1 0:1 / /system rw - ext4 /dev/block/dm-0\n";
    const auto findings = scanNamespaceOnlyMountArtifacts(self, init);
    assert(findings.size() == 1);
    assert(findings.front().signalId == SignalId::ANDROID_MOUNT_OVERLAY);
  }
  {
    constexpr std::string_view self =
      "1 1 0:1 / /debug_ramdisk rw - tmpfs magisk rw\n";
    constexpr std::string_view init =
      "1 1 0:1 / /system rw - tmpfs magisk rw\n";
    assert(scanNamespaceOnlyMountArtifacts(self, init).empty());
  }
  {
    constexpr std::string_view self =
      "1 1 0:1 / /system rw - ext4 /dev/block/dm-0\n";
    constexpr std::string_view init =
      "1 1 0:1 / /system rw - ext4 /dev/block/dm-0\n";
    assert(scanNamespaceOnlyMountArtifacts(self, init).empty());
  }

  // ---- Magisk `module.prop` documents -------------------------------------
  {
    constexpr std::string_view moduleProps =
      "id=zygisk-assistant\n"
      "name=Zygisk Assistant\n"
      "version=1.0\n"
      "author=fixture\n\n"
      "id=tricky_store\n"
      "name=Tricky Store\n";
    const auto modules = parseMagiskModulesProps(moduleProps);
    assert(modules.size() == 2);
    assert(modules.front().id == "zygisk-assistant");
    assert(modules.front().name == "Zygisk Assistant");
    assert(modules.front().version == "1.0");
    assert(modules.front().author == "fixture");
    assert(modules.back().id == "tricky_store");
    assert(modules.back().name == "Tricky Store");
  }
  assert(parseMagiskModulesProps("").empty());
  // A document with a name but no id is still reported.
  {
    constexpr std::string_view nameOnly = "name=Anonymous Module\n";
    const auto modules = parseMagiskModulesProps(nameOnly);
    assert(modules.size() == 1);
    assert(modules.front().name == "Anonymous Module");
  }
  // A document with neither id nor name is dropped.
  {
    constexpr std::string_view versionOnly = "version=1.0\nauthor=nobody\n";
    assert(parseMagiskModulesProps(versionOnly).empty());
  }
  // Keys are trimmed; values keep their content.
  {
    constexpr std::string_view padded = "  id  =  spaced  \nname = N\n";
    const auto modules = parseMagiskModulesProps(padded);
    assert(modules.size() == 1);
    assert(modules.front().id == "spaced");
    assert(modules.front().name == "N");
  }

  // ---- Module manifest classification -------------------------------------
  {
    auto ids = [](const MagiskModule& module) {
      std::vector<std::string_view> out;
      for (const auto& finding : classifyMagiskModule(module)) {
        out.push_back(finding.signalId);
      }
      return out;
    };
    using V = std::vector<std::string_view>;
    // Legacy tokens keep working.
    assert(ids({"zygisk-assistant", "Zygisk Assistant", "", ""}) ==
           V{SignalId::ANDROID_MODULES_HIDING});
    assert(ids({"zygisk_shamiko", "Shamiko", "", ""}) == V{SignalId::ANDROID_MODULES_HIDING});
    assert(ids({"playintegrityfix", "Play Integrity Fix", "", ""}) ==
           V{SignalId::ANDROID_MODULES_SPOOFING});
    // AlwaysStrong ships id=tricky_store, name=AlwaysStrong.
    assert(ids({"tricky_store", "AlwaysStrong", "", ""}) ==
           V{SignalId::ANDROID_MODULES_SPOOFING});
    // Evidence-backed ids added for upstream integrity stacks.
    assert(ids({"specter", "Specter", "", ""}) == V{SignalId::ANDROID_MODULES_SPOOFING});
    assert(ids({"teesim", "TEESimulator", "", ""}) == V{SignalId::ANDROID_MODULES_SPOOFING});
    assert(ids({"playintegrityfork", "Play Integrity Fork", "", ""}) ==
           V{SignalId::ANDROID_MODULES_SPOOFING});
    assert(ids({"PlayIntegrityFork", "", "", ""}) == V{SignalId::ANDROID_MODULES_SPOOFING});
    // Zygisk providers.
    assert(ids({"rezygisk", "ReZygisk", "", ""}) == V{SignalId::ANDROID_ZYGISK_VARIANT_REZYGISK});
    assert(ids({"zygisksu", "Zygisk Next", "", ""}) == V{SignalId::ANDROID_ZYGISK_VARIANT_NEXT});
    // NeoZygisk shares id=zygisksu and must not be attributed to Zygisk Next.
    assert(ids({"zygisksu", "NeoZygisk", "", ""}).empty());
    // Directory-name fallback (no parseable module.prop) uses the id only.
    assert(ids({"specter", "", "", ""}) == V{SignalId::ANDROID_MODULES_SPOOFING});
    // New ids are exact matches, not substrings.
    assert(ids({"specter-theme", "Spectre Wallpapers", "", ""}).empty());
    assert(ids({"teesimx", "", "", ""}).empty());
    // Unrelated modules produce nothing.
    assert(ids({"busybox-ndk", "BusyBox for Android NDK", "", ""}).empty());
    assert(ids({"", "", "", ""}).empty());
  }

  // ---- Custom-ROM system packages ----------------------------------------
  {
    using V = std::vector<std::string>;
    assert(classifyCustomRomPackages(V{}).empty());
    // Unknown names from the edge are ignored.
    assert(classifyCustomRomPackages(V{"com.example.app", "org.lineageos.unknown"}).empty());
    // App-level LineageOS package: custom ROM, but not necessarily LineageOS
    // (CalyxOS reuses org.lineageos.setupwizard).
    {
      const auto f = classifyCustomRomPackages(V{"org.lineageos.setupwizard"});
      assert(f.size() == 1);
      assert(f.front().signalId == SignalId::ANDROID_CUSTOM_ROM);
      assert(f.front().evidence == "custom-rom-package:org.lineageos.setupwizard");
    }
    // LineageOS platform package: custom ROM + LineageOS.
    {
      const auto f = classifyCustomRomPackages(V{"lineageos.platform", "org.lineageos.updater"});
      assert(f.size() == 2);
      assert(f[0].signalId == SignalId::ANDROID_CUSTOM_ROM);
      assert(f[0].evidence == "custom-rom-package:lineageos.platform,org.lineageos.updater");
      assert(f[1].signalId == SignalId::ANDROID_LINEAGE);
    }
    // GrapheneOS / CalyxOS / /e/OS / other ROMs: custom ROM only.
    for (const char* pkg : {"app.seamlessupdate.client", "app.grapheneos.gmscompat",
                            "com.stevesoltys.seedvault", "foundation.e.apps",
                            "org.evolution.updater", "net.pixelos.ota"}) {
      const auto f = classifyCustomRomPackages(V{pkg});
      assert(f.size() == 1);
      assert(f.front().signalId == SignalId::ANDROID_CUSTOM_ROM);
    }
    // Store-distributed GrapheneOS apps are not on the list.
    assert(classifyCustomRomPackages(V{"app.attestation.auditor", "app.grapheneos.camera",
                                       "app.grapheneos.pdfviewer", "ws.xsoh.etar"}).empty());
    // Evidence is capped at three names and duplicates collapse.
    {
      const auto f = classifyCustomRomPackages(V{
        "org.lineageos.jelly", "org.lineageos.jelly", "org.lineageos.recorder",
        "org.lineageos.audiofx", "org.lineageos.eleven", "org.lineageos.twelve"});
      assert(f.front().evidence ==
             "custom-rom-package:org.lineageos.jelly,org.lineageos.recorder,org.lineageos.audiofx,+2");
    }
  }

  // ---- System-property cross-checks ---------------------------------------
  {
    const auto inconsistencies = parseSystemAttributeInconsistencies(SystemAttributes{
      "0",
      "userdebug",
      "1",
      "green",
      "unlocked",
      "device/user/release-keys",
      "test-keys",
      "",
      "1",
      "",
      "",
    });
    assert(inconsistencies.size() == 4);
  }
  // A fully consistent, stock-looking attribute set produces nothing.
  {
    const auto clean = parseSystemAttributeInconsistencies(SystemAttributes{
      "0",
      "user",
      "1",
      "green",
      "locked",
      "device/user/release-keys",
      "release-keys",
      "",
      "",
      "",
      "",
    });
    assert(clean.empty());
  }
  // debuggable=1 with secure=1 is an inconsistency (dev-build hiding).
  {
    const auto findings = parseSystemAttributeInconsistencies(SystemAttributes{
      "1", "user", "1", "green", "locked", "device/user/release-keys",
      "release-keys", "", "", "", "",
    });
    assert(findings.size() == 1);
    assert(findings.front().signalId == SignalId::ANDROID_PROPS_INCONSISTENT_DEBUGGABLE);
  }
  // Verified-boot state is compared case-insensitively.
  {
    const auto findings = parseSystemAttributeInconsistencies(SystemAttributes{
      "0", "user", "1", "GREEN", "UNLOCKED", "device/user/release-keys",
      "release-keys", "", "", "", "",
    });
    assert(findings.size() == 1);
    assert(findings.front().signalId == SignalId::ANDROID_PROPS_INCONSISTENT_VERIFIEDBOOT);
  }
  // Fingerprint/tag disagreement and user-vs-userdebug disagreement both map
  // to the same fingerprint id and deduplicate. (debuggable=1 + secure=0 keeps
  // the debuggable rules quiet so this fixture isolates the fingerprint id.)
  {
    const auto findings = parseSystemAttributeInconsistencies(SystemAttributes{
      "1", "userdebug", "0", "green", "locked", "device/user/release-keys",
      "test-keys", "", "", "", "",
    });
    assert(findings.size() == 1);
    assert(findings.front().signalId == SignalId::ANDROID_PROPS_INCONSISTENT_FINGERPRINT);
  }
  // Any Magisk-specific property is a distinct signal.
  {
    const auto findings = parseSystemAttributeInconsistencies(SystemAttributes{
      "0", "user", "1", "green", "locked", "device/user/release-keys",
      "release-keys", "", "", "running", "",
    });
    assert(findings.size() == 1);
    assert(findings.front().signalId == SignalId::ANDROID_MAGISK_DISABLE_PROP);
  }
  // The map overload forwards the same keys.
  {
    const auto findings = parseSystemAttributeInconsistencies(std::map<std::string, std::string>{
      {"ro.debuggable", "1"},
      {"ro.secure", "1"},
    });
    assert(findings.size() == 1);
    assert(findings.front().signalId == SignalId::ANDROID_PROPS_INCONSISTENT_DEBUGGABLE);
  }

  // ---- `/proc/self/status`: TracerPid -------------------------------------
  assert(parseTracerPid("TracerPid:\t1234\nOther: 1\n") == std::optional<int>(1234));
  assert(parseTracerPid("TracerPid:\t0\n") == std::optional<int>(0));
  assert(parseTracerPid("TracerPid:  42 \n") == std::optional<int>(42));
  assert(parseTracerPid("Name:\tapp\nUid:\t1000\n") == std::nullopt);
  assert(parseTracerPid("TracerPid:\tabc\n") == std::nullopt);
  assert(parseTracerPid("") == std::nullopt);

  // ---- `/sys/fs/selinux/enforce` ------------------------------------------
  assert(parseSelinuxEnforce("1") == std::optional<bool>(true));
  assert(parseSelinuxEnforce("0") == std::optional<bool>(false));
  assert(parseSelinuxEnforce(" 1\n") == std::optional<bool>(true));
  assert(parseSelinuxEnforce("0\n") == std::optional<bool>(false));
  assert(parseSelinuxEnforce("x") == std::nullopt);
  assert(parseSelinuxEnforce("") == std::nullopt);

  // ---- Mount metadata: overlay-filesystem coverage lives in
  // OverlayFsTests.cpp; DenyList coverage in DenyListFingerprintTests.cpp;
  // the clean-device corpus in MountCorpusTests.cpp. ----------------------

  assert(scanMountsForOverlayFs("").empty());

  // ---- Signal catalog spot checks -----------------------------------------
  {
    const auto anonSpec = lookupSignal(SignalId::ANDROID_MAPS_ANON_INJECTION);
    assert(anonSpec.has_value());
    assert(anonSpec->score == 10.0);

    const auto denyListSpec = lookupSignal(SignalId::ANDROID_MOUNT_DENYLIST_UNMOUNT);
    assert(denyListSpec.has_value());
    assert(denyListSpec->score == 5.0);
    assert(denyListSpec->severity == Severity::LOW);
    assert(denyListSpec->reliability == 0.40);

    const auto overlayFsSpec = lookupSignal(SignalId::ANDROID_MOUNT_OVERLAYFS);
    assert(overlayFsSpec.has_value());
    assert(overlayFsSpec->score == 10.0);
    assert(overlayFsSpec->severity == Severity::MEDIUM);
    assert(overlayFsSpec->reliability == 0.55);

    // Unknown ids have no catalog entry (never a positive finding).
    assert(!lookupSignal("android.unknown.future_id").has_value());
  }

  // ---- Own-package redaction -------------------------------------------------
  {
    using namespace std::string_view_literals;
    assert(ownPackageFromCmdline("com.fridakahlo.gallery\0\0"sv) == "com.fridakahlo.gallery");
    assert(ownPackageFromCmdline("com.example.app:remote\0"sv) == "com.example.app");
    assert(ownPackageFromCmdline("zygote64\0"sv).empty());
    assert(ownPackageFromCmdline(""sv).empty());
    assert(ownPackageFromCmdline("/system/bin/app_process.x\0"sv).empty());

    // An app whose package contains a token must not flag itself...
    constexpr std::string_view ownMaps =
      "1000-2000 r-xp 00000000 fd:00 1 /data/app/~~a==/com.fridakahlo.gallery-b==/base.apk\n";
    assert(!scanMapsForHooks(ownMaps).empty());
    std::string storage;
    assert(scanMapsForHooks(redactOwnPackage(ownMaps, "com.fridakahlo.gallery", storage)).empty());

    // ...but a real agent mapped into that same app is still caught.
    constexpr std::string_view injectedMaps =
      "1000-2000 r-xp 00000000 fd:00 1 /data/app/~~a==/com.fridakahlo.gallery-b==/base.apk\n"
      "3000-4000 r-xp 00000000 fd:00 2 /data/local/tmp/frida-agent-64.so\n";
    std::string storage2;
    const auto injected =
      scanMapsForHooks(redactOwnPackage(injectedMaps, "com.fridakahlo.gallery", storage2));
    assert(injected.size() == 1 && injected.front().signalId == SignalId::ANDROID_MAPS_FRIDA);

    // Mount lines carrying the app's own data directory.
    constexpr std::string_view ownMounts =
      "36 35 253:1 /data/com.megapatch.game /data/data/com.megapatch.game rw - ext4 /dev/block/dm-1 rw\n";
    assert(!scanMountsForRootArtifacts(ownMounts, "").empty());
    std::string storage3;
    assert(scanMountsForRootArtifacts(
      redactOwnPackage(ownMounts, "com.megapatch.game", storage3), "").empty());

    // No token in the package: content is returned untouched (no copy).
    std::string storage4;
    assert(redactOwnPackage(ownMaps, "com.example.app", storage4).data() == ownMaps.data());
    assert(redactOwnPackage(ownMaps, "", storage4).data() == ownMaps.data());
  }

  // ---- TracerPid must start a line ---------------------------------------------
  {
    assert(parseTracerPid("Name:\tTracerPid:9\nState:\tS\nTracerPid:\t0\n").value() == 0);
    assert(parseTracerPid("Name:\tapp\nTracerPid:\t42\n").value() == 42);
    assert(parseTracerPid("TracerPid:\t7\n").value() == 7);
    assert(!parseTracerPid("Name:\tTracerPid:9\n").has_value());
  }

  // ---- Sub-suites ----------------------------------------------------------
  runDenyListFingerprintTests();
  runOverlayFsTests();
  runMountCorpusTests();
  runIOSMatcherTests();
  runScoringTests();
  runPropertySerialTests();

  // Cross-platform install-origin provenance mapping (see
  // cpp/InstallOriginResolver.{hpp,cpp}).
  runInstallOriginResolverTests();

  // Informational user/profile context mapping (cpp/UserProfileResolver.hpp).
  runUserProfileResolverTests();

  // Composite signals and their scoring threshold (cpp/CompositeSignals.hpp).
  runCompositeSignalsTests();

  return 0;
}
