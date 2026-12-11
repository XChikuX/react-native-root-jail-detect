# iOS detection policy (v0.17.1 — current)

Consolidated from CLAUDE.md "iOS detection policy" and `cpp/IOSMatchers.hpp`/`cpp/IOSChecks.cpp`. The detection code shipped in v0.12.0 carried fabricated literals and order-coupled classification; v0.13.0 remediated that, and v0.17.1 re-armed source-verified Dopamine/palera1n/TrollStore markers and added preboot residue. The rules below are the floor for any future addition.

## Probe table invariants

`IOS_ARTIFACT_PROBES` in `cpp/IOSMatchers.hpp` (11 entries) is **evidence-backed only**. Every literal must have a public source — jailbreak tool documentation or source. Unverified literals are removed, not kept "to be re-added later". Rootful profile markers (`TrollHelper.app`, palera1n strap markers) are classic artifacts; rootless profile/sideload markers are separate signals and deliberately classify as NONE in the table.

**Never probe** (fabricated / not real paths):

- `/private/preboot/{jb,dopamine,palera1n}` — per-boot layout is tool-specific under `/private/preboot` and unreachable by a fixed literal
- `/private/jb` — `/var` is a symlink to `/private/var`; `/var/jb` is already the canonical rootless link

**Source-verified profile/sideload probes** (added in v0.17.1):

- Dopamine: `/var/jb/.installed_dopamine` (`DOBootstrapper.m`) and `/var/jb` symlink target containing `dopamine-` (target under `/private/preboot/<UUID>/dopamine-<UUID>/procursus`). Other jailbreaks can fake the marker, so prefer the target for attribution.
- palera1n: `/var/jb/.installed_palera1n`, `/var/jb/.palecursus_strapped`, and the rootful equivalents (`Zebra/Controllers/Device/Device.swift`).
- TrollStore: `_TrollStore` / `_TrollStoreLite` at the running app's container root, `.TrollStorePersistenceHelper` in its bundle, and `/Applications/TrollStorePersistenceHelper.app` (`Shared/TSUtil.h`, `RootHelper/main.m`, README). TrollStore itself is not a jailbreak. `/Applications/TrollHelper.app` is instead the documented persistence helper on jailbroken iOS 14 and is a classic artifact. `apple-magnifier://` is still never probed.

## Preboot residue (hypothesis)

Dopamine Hide Jailbreak unlinks `/var/jb` but leaves the preboot bootstrap. `scanPrebootResidue()` enumerates `/private/preboot/<boot-manifest-hash>/` with strict entry/deadline bounds and matches Dopamine's own rules: `dopamine-` + 6 chars, legacy `jb-` + 6 chars, and known rootless markers inside `procursus/` (`IOS_ROOTLESS_MARKERS`). Permission failure is silent, never positive. The signal is low 5 / reliability 0.40 until sandbox reachability is measured on-device.

**Classification is a pure table lookup**, never substring matching. Path → class is determined by iterating the probe table; iteration order does not matter. `IOSMatchersTests.cpp` pins this (the v0.12.0 bug was order-coupled: first matching class won, missing the secondary class on hybrid devices).

## dyld image matching

`matchLoadedImage()` in `cpp/IOSMatchers.hpp`:

- **Case-insensitive tokens** (`ellekit` in any capitalization, `shadowcore` / `shadow.dylib` / `shadow.framework`, etc.) — v0.12.0 had case-sensitive matching that missed mixed case. Shadow tokens are specific to jjolano/shadow; a generic `shadow` substring is deliberately avoided.
- **Provenance rules** `/var/jb/` and `/.jbroot` → hook verdict (catches fully-renamed frameworks loaded from bootstrap).
- **At most ONE dyld signal per pass** — intentional. Don't "fix" this; the catalog aggregates via `IOS_DYLD_HOOK` id.
- Benign lookalike guards (`legitgadget` not matching, `libRosaliaCore` ≠ `rosalie`) are pinned in `IOSMatcherTests.cpp`. Don't widen the substrings.

## Roothide ceiling (documented expected-FN)

Roothide randomizes `.jbroot-<id>` bootstrap under `/var/containers/Bundle/Application/.jbroot-<brand>` to defeat path-table detection. Only **loaded** roothide images are caught (via the provenance rule). `IOSMatcherTests.cpp` pins this as an expected negative on the path table.

**Never claim roothide coverage in user-facing copy.**

## LSApplicationQueriesSchemes prerequisite

`UIApplication.canOpenURL` silently returns `false` for any scheme NOT in the host app's `LSApplicationQueriesSchemes` Info.plist key. The cap is 50 for apps linked on iOS 15+, 25 for iOS 27+. `canOpenURL` itself remains available (no deprecation in the current UIKit SDK).

- Repo Expo config plugin (`app.plugin.js`) merges the default schemes (`cydia`, `sileo`, `zbra`, `filza`) during prebuild. Pass `schemeCap: 25` if the app links on iOS 27+.
- Bare RN apps must add the key manually; this is documented in `src/specs/UrlSchemeOptions.ts` JSDoc.
- Default behavior: warn via `console.warn` (NOT throw) when the list exceeds the cap.

## URL schemes: one probe per Swift↔C++ call

`cpp/IOSChecks.cpp` calls `probe->canOpenUrl(scheme)` once per scheme rather than passing a `string[]`. Crossing the Swift-C++ boundary with `std::vector` triggers Sequence-conformance interop overhead. Each scheme → one call is the cheaper shape.

## `LSApplicationQueriesSchemes` ordering

Info.plist merging in `app.plugin.js` deduplicates by `Set`, preserves order from the host app first then the merged-from-default list. Files don't share canonical ordering between prebuilds — fine.

## AppTransaction migration (deferred)

`Bundle.appStoreReceiptURL` is deprecated since iOS 18. The modern replacement is StoreKit 2 `AppTransaction.shared` (iOS 16+, JWS verification on-device). Currently implemented in `ios/HybridAppStoreReceiptProbe.swift` with `appStoreReceiptURL` as the iOS 15 + AppTransaction-failure fallback. The StoreKit 2 path IS the modern path — keep both for the foreseeable future. Don't drop the fallback until min target moves to iOS 16+.

## Sandbox-write signal split

v0.13.0 split the Android and iOS sandbox-write signals (`android.sandbox.write` vs `ios.sandbox.write`). The iOS reason text deliberately names the failure mode ("the process sandbox is absent or escaped") because writes succeed in fewer environments on iOS than Android and the wording should match the platform's actual semantics.