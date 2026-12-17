///
/// IOSMatcherTests.cpp
///
/// Host-side fixture coverage for the pure iOS matching logic in
/// `IOSMatchers.hpp` (WS-I-D): the artifact-probe table/classification and
/// the dyld loaded-image matcher. Pure and deterministic — no filesystem, no
/// dyld APIs — so the iOS detection logic is finally testable without
/// hardware (the structural gap that let the v0.12.0 fabricated paths and
/// case-sensitive dyld matching ship).
///
/// Corpora mirror the Android suite's discipline:
///   - Clean corpus: stock iOS image paths and non-artifact paths must not
///     classify and must not match.
///   - Rooted corpus: rootless layout (symlink targets, TweakInject), rootful
///     classic artifacts, including mixed-case and renamed variants.
///   - Evasion corpus: roothide-shaped `.jbroot` references are PINNED
///     EXPECTED NEGATIVES for the path table (documented ceiling) and
///     expected positives for the loaded-image provenance rule; benign
///     lookalikes must not fire.
///

#include "IOSMatchers.hpp"
#include "SignalCatalog.hpp"

#include <algorithm>
#include <cassert>
#include <string_view>
#include <vector>

using namespace margelo::nitro::rootjaildetect;

void runIOSMatcherTests() {
  // ---- Probe table sanity ---------------------------------------------------
  // Every probe classifies to its declared class; table paths are unique.
  {
    std::vector<std::string_view> seen;
    for (const IOSArtifactProbe& probe : IOS_ARTIFACT_PROBES) {
      assert(classifyIOSArtifactPath(probe.path) == probe.clazz);
      assert(std::find(seen.begin(), seen.end(), probe.path) == seen.end());
      seen.push_back(probe.path);
    }
    // Fabricated literals must NOT be in the artifact table. The Dopamine
    // marker and the TrollStore markers are real but are separate signals
    // (`ios.jailbreak.dopamine` / `ios.sideload.trollstore`), not artifact
    // classes, so they deliberately classify as NONE here.
    assert(classifyIOSArtifactPath("/var/containers/Bundle/trollstoreapp") ==
           IOSArtifactClass::NONE);
    assert(classifyIOSArtifactPath("/var/containers/Bundle/.trollstoreappinstalled") ==
           IOSArtifactClass::NONE);
    assert(classifyIOSArtifactPath("/var/jb/.installed_dopamine") == IOSArtifactClass::NONE);
    assert(classifyIOSArtifactPath("/var/jb/.installed_palera1n") == IOSArtifactClass::NONE);
    assert(classifyIOSArtifactPath("/private/jb") == IOSArtifactClass::NONE);
    assert(classifyIOSArtifactPath("/private/preboot/jb") == IOSArtifactClass::NONE);
    assert(classifyIOSArtifactPath("/private/preboot/dopamine") == IOSArtifactClass::NONE);
    assert(classifyIOSArtifactPath("/private/preboot/palera1n") == IOSArtifactClass::NONE);
  }

  // ---- Artifact classification ----------------------------------------------
  // Rootless convention (iOS 15+): exact table paths only.
  assert(classifyIOSArtifactPath("/var/jb") == IOSArtifactClass::ROOTLESS);
  assert(classifyIOSArtifactPath("/private/var/jb") == IOSArtifactClass::NONE); // same link, not probed twice
  assert(classifyIOSArtifactPath("/var/jb/usr/lib/TweakInject.dylib") ==
         IOSArtifactClass::ROOTLESS);
  assert(classifyIOSArtifactPath("/var/jb/usr/lib/TweakLoader.dylib") ==
         IOSArtifactClass::ROOTLESS);

  // Classic rootful artifacts.
  assert(classifyIOSArtifactPath("/Applications/Cydia.app") == IOSArtifactClass::CLASSIC);
  assert(classifyIOSArtifactPath("/Applications/Sileo.app") == IOSArtifactClass::CLASSIC);
  assert(classifyIOSArtifactPath("/Applications/Zebra.app") == IOSArtifactClass::CLASSIC);
  assert(classifyIOSArtifactPath("/Applications/TrollHelper.app") == IOSArtifactClass::CLASSIC);
  assert(classifyIOSArtifactPath("/Library/MobileSubstrate/MobileSubstrate.dylib") ==
         IOSArtifactClass::CLASSIC);
  assert(classifyIOSArtifactPath("/.procursus_strapped") == IOSArtifactClass::CLASSIC);
  assert(classifyIOSArtifactPath("/.palecursus_strapped") == IOSArtifactClass::CLASSIC);
  assert(classifyIOSArtifactPath("/.installed_palera1n") == IOSArtifactClass::CLASSIC);

  // Clean corpus: stock paths and lookalikes never classify.
  assert(classifyIOSArtifactPath("/") == IOSArtifactClass::NONE);
  assert(classifyIOSArtifactPath("/System/Library/CoreServices/SpringBoard.app") ==
         IOSArtifactClass::NONE);
  assert(classifyIOSArtifactPath("/private/var/containers/Bundle/Application/ABC/app.app") ==
         IOSArtifactClass::NONE);
  assert(classifyIOSArtifactPath("/private/preboot/12345678-AB/jb/usr/bin") ==
         IOSArtifactClass::NONE); // the REAL randomized layout — table is exact-match
  assert(classifyIOSArtifactPath("/var/jbx") == IOSArtifactClass::NONE);
  assert(classifyIOSArtifactPath("/var/jb/other/file") == IOSArtifactClass::NONE);
  assert(classifyIOSArtifactPath("") == IOSArtifactClass::NONE);

  // PINNED EXPECTED NEGATIVE (documented ceiling): roothide randomizes its
  // bootstrap under `/var/containers/Bundle/Application/.jbroot-<brand>` and
  // deliberately avoids `/private/preboot`. Path-table detection against a
  // hidden roothide bootstrap is a permanent FN; do not "fix" this fixture —
  // only loaded-image provenance (below) can catch active roothide tweaks.
  assert(classifyIOSArtifactPath(
           "/var/containers/Bundle/Application/.jbroot-FA89B1D3A589") ==
         IOSArtifactClass::NONE);

  // ---- Corroborating probes (pure helpers) -----------------------------------
  {
    // Bootstrap package tooling is a separate evidence class from the
    // bootstrap link. Test the canonical table directly (no test-only
    // predicate).
    assert(IOS_BOOTSTRAP_PACKAGE_PROBES.size() == 3);
    const auto hasPackageProbe = [](std::string_view path) {
      return std::find(IOS_BOOTSTRAP_PACKAGE_PROBES.begin(),
                       IOS_BOOTSTRAP_PACKAGE_PROBES.end(),
                       path) != IOS_BOOTSTRAP_PACKAGE_PROBES.end();
    };
    assert(hasPackageProbe("/var/jb/Applications/Sileo.app"));
    assert(hasPackageProbe("/var/jb/Applications/Zebra.app"));
    assert(hasPackageProbe("/var/jb/usr/bin/dpkg"));
    assert(!hasPackageProbe("/var/jb"));
    assert(!hasPackageProbe("/Applications/Sileo.app"));
    assert(!hasPackageProbe("/var/jb/usr/lib/TweakLoader.dylib"));
    assert(!hasPackageProbe("/var/jb/usr/lib/TweakInject.dylib"));

    // Preboot residue naming and marker tables are source-backed (Dopamine
    // DOEnvironmentManager.m, Zebra Device.swift, ElleKit postinst).
    assert(IOS_ROOTLESS_MARKERS.size() == 7);
    assert(std::find(IOS_ROOTLESS_MARKERS.begin(), IOS_ROOTLESS_MARKERS.end(),
                     ".installed_palera1n") != IOS_ROOTLESS_MARKERS.end());
    assert(std::find(IOS_ROOTLESS_MARKERS.begin(), IOS_ROOTLESS_MARKERS.end(),
                     ".palecursus_strapped") != IOS_ROOTLESS_MARKERS.end());
    assert(isModernDopaminePrebootResidueName("dopamine-ABC123"));
    assert(!isModernDopaminePrebootResidueName("dopamine-ABC1234"));
    assert(isLegacyPrebootResidueName("jb-ABC123"));
    assert(!isLegacyPrebootResidueName("jb-ABC1234"));
    assert(isPrebootResidueName("dopamine-ABC123"));
    assert(isPrebootResidueName("jb-ABC123"));
    assert(!isPrebootResidueName("procursus"));
    assert(classifyIOSPrebootProfile(true, false, false) ==
           IOSPrebootProfile::DOPAMINE);
    assert(classifyIOSPrebootProfile(true, true, false) ==
           IOSPrebootProfile::PALERA1N);
    assert(classifyIOSPrebootProfile(true, false, true) ==
           IOSPrebootProfile::OTHER);
    assert(classifyIOSPrebootProfile(false, false, false) ==
           IOSPrebootProfile::NONE);

    // TrollStore markers live at the app container root; derive it from the
    // main executable without Foundation.
    assert(deriveIOSBundleContainerDir(
             "/private/var/containers/Bundle/Application/UUID/MyApp.app/MyApp") ==
           "/private/var/containers/Bundle/Application/UUID");
    assert(deriveIOSBundleContainerDir("/Applications/System.app/System") ==
           "/Applications");
    assert(deriveIOSBundleContainerDir("MyApp").empty());
    assert(deriveIOSBundleContainerDir("").empty());
    assert(IOS_TROLLSTORE_MARKER == "_TrollStore");
    assert(IOS_TROLLSTORE_LITE_MARKER == "_TrollStoreLite");
    assert(IOS_TROLLSTORE_PERSISTENCE_MARKER == ".TrollStorePersistenceHelper");

    // Dopamine's preboot target identifies the profile without reading inside
    // the bootstrap; case-insensitive like the dyld token rules.
    assert(isDopamineBootstrapTarget(
      "/private/preboot/1234/dopamine-ABCD/procursus"));
    assert(isDopamineBootstrapTarget("/private/preboot/1234/DOPAMINE-ABCD/procursus"));
    assert(!isDopamineBootstrapTarget("/private/preboot/1234/jb"));
    assert(!isDopamineBootstrapTarget(""));

    // Rootful vs stock/rootless root filesystem mount flags (MNT_RDONLY is
    // supplied by the platform caller).
    assert(isRootfsWritable(0x0, 0x1));
    assert(!isRootfsWritable(0x1, 0x1));
    assert(!isRootfsWritable(0x0, 0x0)); // unknown flag: never claim writable
  }

  // ---- dyld image matching ---------------------------------------------------
  // Hooking-framework tokens, case-insensitive (v0.12.0 missed mixed case).
  {
    const IOSImageVerdict v = matchLoadedImage(
      "/private/var/jb/usr/lib/TweakInject/ElleKit.dylib");
    assert(v.hook && !v.frida);
  }
  assert(matchLoadedImage("/usr/lib/ELLEKIT.dylib").hook);
  assert(matchLoadedImage("/usr/lib/ElleKit.dylib").hook);
  assert(matchLoadedImage("/Library/MobileSubstrate/MobileSubstrate.dylib").hook);
  assert(matchLoadedImage("/usr/lib/CydiaSubstrate").hook);
  assert(matchLoadedImage("/usr/lib/libhooker.dylib").hook);
  assert(matchLoadedImage("/usr/lib/Substitute.framework/Substitute").hook);
  assert(matchLoadedImage("/usr/lib/rosalie.dylib").hook);
  assert(matchLoadedImage("/usr/lib/cynject.dylib").hook);
  assert(matchLoadedImage("/usr/lib/ShadowCore.dylib").hook);
  assert(matchLoadedImage("/Library/Frameworks/Shadow.framework/Shadow").hook);
  assert(matchLoadedImage("/usr/lib/Shadow.dylib").hook);
  assert(!matchLoadedImage("/usr/lib/libShadowRules.dylib").hook);

  // Frida / renamed gadget class.
  assert(matchLoadedImage("/usr/lib/frida-gadget.dylib").frida);
  assert(matchLoadedImage("/Frameworks/FridaR.dylib").frida);
  assert(matchLoadedImage("/usr/lib/libgadget.dylib").frida);
  assert(matchLoadedImage("/usr/lib/renamed-gadget.dylib").frida);
  {
    const IOSImageVerdict v = matchLoadedImage("/usr/lib/libgadget.dylib");
    assert(v.frida && !v.hook);
  }

  // Provenance rules: loaded from the rootless bootstrap tree or referencing
  // a roothide `.jbroot` symlink — catches fully renamed frameworks.
  assert(matchLoadedImage("/private/var/jb/usr/lib/SomeRenamedLib.dylib").hook);
  assert(matchLoadedImage(
           "/var/containers/Bundle/Application/.jbroot-5745/usr/lib/lib.dylib").hook);
  assert(matchLoadedImage(
           "@loader_path/.jbroot/usr/lib/libroothide.dylib").hook);
  {
    const IOSImageVerdict v = matchLoadedImage("/private/var/jb/usr/lib/totally_benign_name.dylib");
    assert(v.hook && !v.frida);
  }

  // Clean corpus: stock image paths never match.
  assert(!matchLoadedImage("/System/Library/Frameworks/UIKit.framework/UIKit").hook);
  assert(!matchLoadedImage("/usr/lib/system/libsystem_c.dylib").hook);
  assert(!matchLoadedImage(
           "/private/var/containers/Bundle/Application/UUID/App.app/App").hook);
  assert(!matchLoadedImage("/Developer/Library/InjectedLibraries/RLHubProtocol.dylib").hook);

  // Benign lookalikes must not fire: `legitgadget` contains neither the
  // `libgadget` nor the `gadget.dylib` token; `libRosaliaCore` is one letter
  // away from the `rosalie` token and must not match (guards against sloppy
  // substring widening).
  assert(!matchLoadedImage("/Frameworks/legitgadget.framework/legitgadget").frida);
  assert(!matchLoadedImage("/Frameworks/legitgadget.framework/legitgadget").hook);
  assert(!matchLoadedImage("/usr/lib/libRosaliaCore.dylib").hook);
  assert(!matchLoadedImage("/usr/lib/libSubstitutonManager.dylib").hook);
  assert(!matchLoadedImage("").hook && !matchLoadedImage("").frida);

  // ---- Catalog spot checks ----------------------------------------------------
  {
    // TrollStore stays low-weight: it proves sideloading, not jailbreaking.
    const auto trollstore = lookupSignal(SignalId::IOS_SIDeload_TROLLSTORE);
    assert(trollstore.has_value());
    assert(trollstore->score == 5.0);
    assert(trollstore->severity == Severity::LOW);
    assert(trollstore->reliability == 0.35 && trollstore->reliability < 0.8);
    const auto palera1n = lookupSignal(SignalId::IOS_JAILBREAK_PALERA1N);
    const auto preboot = lookupSignal(SignalId::IOS_JAILBREAK_PREBOOT_RESIDUE);
    assert(palera1n.has_value() && preboot.has_value());
    assert(preboot->score == 5.0 && preboot->reliability == 0.40);

    const auto rootless = lookupSignal(SignalId::IOS_JAILBREAK_ROOTLESS);
    const auto classic = lookupSignal(SignalId::IOS_JAILBREAK_ARTIFACT);
    const auto packages = lookupSignal(SignalId::IOS_JAILBREAK_BOOTSTRAP_PACKAGES);
    const auto rootfs = lookupSignal(SignalId::IOS_JAILBREAK_ROOTFS_WRITABLE);
    assert(rootless.has_value() && classic.has_value());
    assert(packages.has_value() && rootfs.has_value());

    // A single artifact class alone (20) is below the default minScore of 40.
    // Rootless corroborators and palera1n markers reach it without relying on
    // tweak injection into the calling app or on declared URL schemes.
    assert(rootless->score + classic->score == 40.0);  // hybrid device
    assert(rootless->score + packages->score == 40.0); // rootless + package tooling
    assert(rootless->score + palera1n->score == 40.0);  // rootless palera1n markers
    assert(classic->score + palera1n->score == 40.0);  // rootful palera1n markers
    // The writable-rootfs probe remains a low-weight hypothesis until its
    // fakefs/bindfs mount flags are measured on-device.
    assert(classic->score + rootfs->score == 30.0);
    assert(rootfs->score < 40.0);
    assert(preboot->score + palera1n->score + packages->score == 45.0); // hidden palera1n
    assert(rootfs->severity == Severity::LOW);
    assert(rootfs->reliability == 0.55 && rootfs->reliability < 0.8);
  }

  // ---- App-identity-aware image matching -------------------------------------
  {
    constexpr std::string_view mainExe =
      "/private/var/containers/Bundle/Application/1A2B/FridaKahlo.app/FridaKahlo";
    // The app's own executable and its ordinary frameworks never match on the
    // bundle name.
    assert(!matchLoadedImage(mainExe, mainExe).frida);
    assert(!matchLoadedImage(
      "/private/var/containers/Bundle/Application/1A2B/FridaKahlo.app/Frameworks/hermes.framework/hermes",
      mainExe).frida);
    // Baseline: the single-argument matcher does flag those paths.
    assert(matchLoadedImage(mainExe).frida);
    // An embedded gadget inside the bundle is still caught.
    assert(matchLoadedImage(
      "/private/var/containers/Bundle/Application/1A2B/FridaKahlo.app/Frameworks/FridaGadget.dylib",
      mainExe).frida);
    // Images outside the bundle are matched on the full path.
    assert(matchLoadedImage("/usr/lib/frida/frida-agent.dylib", mainExe).frida);
    assert(matchLoadedImage("/var/jb/usr/lib/TweakInject.dylib", mainExe).hook);
    assert(!matchLoadedImage("/usr/lib/libSystem.B.dylib", mainExe).hook);
    // Unknown main executable: identical to the single-argument matcher.
    assert(matchLoadedImage("/usr/lib/frida/frida-agent.dylib", "").frida);
  }

  // ---- Developer Mode sysctl decoding --------------------------------------
  // Width is undocumented: any non-zero byte in the reported length is "on".
  {
    assert(std::string_view(IOS_DEVELOPER_MODE_SYSCTL) ==
           "security.mac.amfi.developer_mode_status");
    const unsigned char off4[8] = {0, 0, 0, 0, 0, 0, 0, 0};
    const unsigned char on4[8] = {1, 0, 0, 0, 0, 0, 0, 0};
    const unsigned char onHigh[8] = {0, 0, 0, 1, 0, 0, 0, 0};
    const unsigned char trailing[8] = {0, 0, 0, 0, 1, 0, 0, 0};
    assert(decodeDeveloperModeStatus(off4, 4) == std::optional<bool>(false));
    assert(decodeDeveloperModeStatus(on4, 4) == std::optional<bool>(true));
    assert(decodeDeveloperModeStatus(on4, 1) == std::optional<bool>(true));
    assert(decodeDeveloperModeStatus(onHigh, 4) == std::optional<bool>(true));
    assert(decodeDeveloperModeStatus(off4, 8) == std::optional<bool>(false));
    // Bytes beyond the kernel-reported length are ignored.
    assert(decodeDeveloperModeStatus(trailing, 4) == std::optional<bool>(false));
    assert(decodeDeveloperModeStatus(trailing, 8) == std::optional<bool>(true));
    // Empty, over-long, or missing buffers are no data, never "off".
    assert(!decodeDeveloperModeStatus(on4, 0).has_value());
    assert(!decodeDeveloperModeStatus(on4, 9).has_value());
    assert(!decodeDeveloperModeStatus(nullptr, 4).has_value());
    // Catalog: hypothesis weight; the availability marker scores nothing.
    assert(lookupSignal(SignalId::IOS_SETTINGS_DEVELOPER_MODE)->score == 5.0);
    assert(lookupSignal(SignalId::IOS_SETTINGS_DEVELOPER_MODE)->severity == Severity::LOW);
    assert(platformForSignal(SignalId::IOS_SETTINGS_DEVELOPER_MODE) == Platform::IOS);
    assert(lookupSignal(SignalId::IOS_CHECK_DEVELOPER_MODE)->score == 0.0);
  }
}
