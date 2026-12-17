import type { HybridObject } from 'react-native-nitro-modules';
import type { CompromiseAssessment } from './CompromiseAssessment';
import type { InstallOrigin } from './InstallOrigin';
import type { UserProfile } from './UserProfile';
import type { RootJailDetectOptions } from './RootJailDetectOptions';
import type { SecurityWatchdog } from './SecurityWatchdog.nitro';

/**
 * Root device-risk HybridObject. Implemented in shared C++ so that scoring,
 * the signal catalog, pattern matching, and `/proc` parsing (Android) are
 * shared across platforms. Platform-specific probes (PackageManager, system
 * properties, sandbox, `_dyld`, debugger state) live in thin Swift/Kotlin
 * edge objects that the C++ core can call through their generated spec API.
 *
 * New Architecture only. There is no Old-Architecture bridge fallback.
 *
 * The legacy published JS API (`isDeviceCompromised`, `isEmulator`,
 * `isDebuggerAttached`, `getDetectionReasons`, `startSecurityWatchdog`,
 * `stopSecurityWatchdog`) is preserved as a thin wrapper over
 * {@linkcode RootJailDetect.checkDetailed} in `src/index.tsx`.
 *
 * @see {@linkcode RootJailDetect.checkDetailed}
 */
export interface RootJailDetect
  extends HybridObject<{ ios: 'c++'; android: 'c++' }> {
  /**
   * Apply configuration that persists on the native object and affects
   * subsequent {@linkcode RootJailDetect.checkDetailed} passes and the
   * {@linkcode SecurityWatchdog}. Passing `undefined` for a field keeps the
   * existing value.
   *
   * Synchronous because it only updates in-memory configuration; the next
   * detection pass observes the new values.
   *
   * @see {@linkcode RootJailDetectOptions}
   */
  configure(options: RootJailDetectOptions): void;
  /**
   * Run all enabled device-risk checks within the configured
   * {@linkcode RootJailDetectOptions.timeoutMs} budget and return the
   * aggregated {@linkcode CompromiseAssessment}.
   *
   * Returns a Promise because the pass reads files, inspects memory maps,
   * enumerates packages, and may perform other work that must not block the
   * JS caller thread.
   *
   * Checks that cannot complete within the budget report
   * {@linkcode DetectionSignal.unavailable} signals and the result is marked
   * {@linkcode CompromiseAssessment.partial} rather than failing the call.
   */
  checkDetailed(): Promise<CompromiseAssessment>;

  /**
   * Alias for {@linkcode checkDetailed}. Provided for callers that prefer the
   * `assess*` verb in security-policy code. Implementations should defer to
   * `checkDetailed()`; the two names are behaviorally identical.
   */
  assessRisk?(): Promise<CompromiseAssessment>;

  /**
   * Resolve where the running app was installed from, on a best-effort
   * informational basis. See {@linkcode InstallOrigin} for per-platform
   * semantics and limitations.
   *
   * Returns a Promise because on Android this performs a PackageManager
   * binder query that must not block the JS caller thread. Any probe failure
   * resolves to `'unknown'` rather than rejecting; inability to inspect is
   * never a claim.
   *
   * This is provenance, not attestation: it never contributes to the scored
   * {@linkcode CompromiseAssessment} and has no corresponding signal id on
   * iOS. Pair with Play Integrity / App Attest for authenticity decisions.
   */
  getInstallOrigin(): Promise<InstallOrigin>;

  /**
   * Resolve which Android user or profile the app is running in (main user,
   * work profile, Island/Shelter isolation profile, another profile such as
   * a clone profile or Private Space, or a secondary user). See {@linkcode UserProfile} for the
   * values and per-OS-version limits.
   *
   * Returns a Promise because on Android this queries `UserManager` /
   * `DevicePolicyManager` through binder off the JS caller thread. Any probe
   * failure resolves to `'unknown'`; iOS always resolves `'unknown'`.
   *
   * Informational: this getter never contributes to the scored
   * {@linkcode CompromiseAssessment}. Separately, the check pass emits the
   * low-weight `android.profile.non_primary` signal from the same classifier
   * (clone/isolation/secondary results only; never work profiles). Decide
   * policy in app code.
   */
  getUserProfile(): Promise<UserProfile>;
  /**
   * Create or return the singleton {@linkcode SecurityWatchdog} owned by this
   * root object. The watchdog consumes {@linkcode RootJailDetect.checkDetailed}
   * with the configured threshold and does not duplicate detection logic.
   */
  getWatchdog(): SecurityWatchdog;
}
