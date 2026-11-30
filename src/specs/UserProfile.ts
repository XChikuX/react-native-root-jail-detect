/**
 * Which Android user or profile the running app was launched in, as best as
 * public platform APIs can tell. This is context information, not a security
 * finding: work profiles, OEM "dual apps" and Private Space are all legitimate.
 *
 * - `'primary'`: the device's main user — the system user, or on
 *   headless-system-user devices (mostly Android Automotive) a full,
 *   non-profile user. Public APIs cannot single out the "main" user among
 *   several full users there.
 * - `'work_profile'`: a managed (work) profile owned by a device-policy app
 *   such as an enterprise MDM (`UserManager.isManagedProfile()`, Android 11+).
 * - `'isolation_profile'`: a managed profile whose profile owner is a known
 *   privacy-isolation app — Island (`com.oasisfeng.island`), Insular
 *   (`com.oasisfeng.island.fdroid`) or Shelter (`net.typeblog.shelter`).
 * - `'other_profile'`: a non-managed profile (`UserManager.isProfile()`,
 *   Android 13+), e.g. the Android 14+ app-clone profile, Android 15+ Private
 *   Space, or an OEM "dual apps" / "parallel apps" profile.
 * - `'secondary_user'`: a full user that is not the main user (multi-user
 *   phones/tablets, guest user, OEM "second space"), Android 13+.
 * - `'non_primary'`: not the main user, but the OS version is too old to tell
 *   which kind (Android 7–12 without a managed-profile or isolation-app match).
 * - `'unknown'`: the platform could not be inspected, or the concept does not
 *   apply (always on iOS, which has no per-app user profiles).
 *
 * App-virtualization containers that run apps inside another app's process
 * (Parallel Space-style cloners) are a different mechanism and are not
 * reported here.
 */
export type UserProfile =
  | 'primary'
  | 'work_profile'
  | 'isolation_profile'
  | 'other_profile'
  | 'secondary_user'
  | 'non_primary'
  | 'unknown';
