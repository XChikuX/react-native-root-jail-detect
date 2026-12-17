# SignalCatalog contract (PUBLIC)

## Signal ids are public contract

Once an id appears in `cpp/SignalCatalog.hpp` (via the `SignalId::*` constants), it cannot be:

- **Renamed** — call sites use the raw string id to reason about what fired. Renaming is a breaking change.
- **Reused for a different meaning** — even if weight/severity tuning is allowed.
- **Removed silently** — remove the id from `SignalCatalog.hpp` AND `src/wrappers.ts` `signalReasons` map AND any `*.test.tsx`/Jest catalog expectation at the same time, with a CHANGELOG note.

New ids added over the project lifetime live as additions, never mutations of existing ids.

## Signal catalog is a flat `if`-chain, not a map

`cpp/SignalCatalog.cpp` `lookupSignal()` uses a flat `if (id == SignalId::X) return ...; if (id == SignalId::Y) return ...;` pattern. Reasons:

- Avoids static-initialization-order fiasco with a `std::unordered_map`.
- Reads top-to-bottom exactly like the documentation.
- Adding a signal = one new `if` line; weights mirror README's Signal Catalog section — keep them in sync.

## Weights mirror README's Signal Catalog table

If you change a weight in `lookupSignal()`, the README table needs the same change. **No script enforces this** — review the diff.

## Weight floors and rationale

- **High-severity** (≥25): `ANDROID_MOUNT_MAGISK` 35, `ANDROID_MAPS_*` 30, `ANDROID_SELINUX_PERMISSIVE` 25, etc.
- **Medium-severity**: `ANDROID_EMULATOR` 20, `ANDROID_BOOTLOADER_UNLOCKED` 20, etc.
- **Low-severity**: debug build signals at 5 (high FP on legitimate dev builds, hidden by Shamiko).
- Debugger signals at 0 (`ANDROID_DEBUGGER_TRACERPID`) — informational only; folded into `CompromiseAssessment.debuggerDetected`, NOT into `.compromised` unless `treatDebuggerAsCompromise` is true.

## `unavailable: true` signals — domain semantics

`DetectionSignal.unavailable = true` is checked in `Scoring.hpp` `aggregateSignals()` — never counts toward the score, never raises confidence. Reserved for checks that could not run because `timeoutMs` expired or a probe failed. **Strict semantics**: `unavailable` is "no data", never "no compromise" and never "compromised". Documented in `getDetectionReasons()` test cases that filter them out.

## Active iOS corroboration signals

- `ios.jailbreak.bootstrap_packages` — medium 20, reliability 0.70: `Sileo.app`, `Zebra.app`, or `dpkg` under `/var/jb`. Tweak loaders are already rootless artifact evidence and are deliberately excluded, so one file cannot double-count.
- `ios.jailbreak.rootfs_writable` — low 10, reliability 0.55: `statfs("/")` reports a writable root filesystem (rootful hypothesis; fakefs/bindfs mount flags still need on-device measurement).
- `ios.jailbreak.dopamine` — medium 20: `/var/jb` symlink target containing `dopamine-`, falling back to `/var/jb/.installed_dopamine`.
- `ios.jailbreak.palera1n` — medium 20: `.installed_palera1n` or `.palecursus_strapped` at the active/preboot jailbreak root (Zebra `Device.swift`).
- `ios.jailbreak.preboot_residue` — low 5, reliability 0.40: `dopamine-<6 chars>` / legacy `jb-<6 chars>` or a known rootless marker under `/private/preboot/<boot-manifest-hash>` (hypothesis; sandbox reachability unmeasured).
- `ios.sideload.trollstore` — low 5, reliability 0.35: `_TrollStore` / `_TrollStoreLite` in the running app's container, `.TrollStorePersistenceHelper` in its bundle, or `/Applications/TrollStorePersistenceHelper.app`. TrollStore itself is not a jailbreak.

## Parked ids (no active probe, kept for forward compat)

None currently. Re-arming a parked id requires a verified observable AND a clean-corpus fixture pinning the FP floor.

## Per-id reliability + Scoring rules

`Scoring.hpp` `aggregateSignals()`:

- Per-id dedup (first occurrence wins, later ones dropped — see `ScoringTests.cpp`)
- Summed, clamped to `[0, 100]`
- Defensive floor at 0 (negative weights can never underflow)
- Confidence ladder: EMPTY→LOW, single-LOW→LOW, single-MEDIUM→MEDIUM, two-MEDIUM→HIGH (independent corroboration), single-HIGH→MEDIUM, two-HIGH→HIGH, two-HIGH across two categories with score≥80→EXTREME
## Composite signals (Android)

- `android.settings.developer_options` — low 5, reliability 0.30 (`Settings.Global.DEVELOPMENT_SETTINGS_ENABLED`, `@Readable`).
- `android.profile.non_primary` — low 5, reliability 0.35 (`isScoredNonPrimaryProfile()`: clone/isolation/secondary/non_primary; never work profile).
- `android.composite.dev_clone_sideload` — medium 20, reliability 0.50: fires only with both of the above plus `android.install.origin.other` (10). Triple = 40 = default `minScore`; every subset < 40. Rule in `cpp/CompositeSignals.hpp`, pinned by `cpp/tests/CompositeSignalsTests.cpp`. Make combinations decisive with a composite, never by inflating the inputs.

## iOS Developer Mode

- `ios.settings.developer_mode` — low 5, reliability 0.30: `sysctlbyname("security.mac.amfi.developer_mode_status")` non-zero on iOS 16+. Single-source (Jamf Predator analysis); not Apple-documented; sandbox readability unmeasured.
- `ios.check.developer_mode` — zero-weight unavailable marker when the read fails on iOS 16+ (no data, never "off").
