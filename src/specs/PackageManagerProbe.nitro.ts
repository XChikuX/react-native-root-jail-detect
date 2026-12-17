import type { HybridObject } from 'react-native-nitro-modules';

/**
 * Android edge HybridObject for PackageManager enumeration of known root packages.
 *
 * This probes the Android PackageManager for installed packages that are commonly
 * associated with root access (Magisk, SuperSU, KingRoot, etc.). On iOS this
 * object is a no-op stub because PackageManager is Android-specific.
 */
export interface PackageManagerProbe extends HybridObject<{ ios: 'c++'; android: 'kotlin' }> {
  /**
   * Check if any known root management packages are installed.
   * Returns a list of detected package names.
   */
  getInstalledRootPackages(): string[];

  /** Check for hiding/framework manager packages such as HMA and LSPosed. */
  getInstalledHidingPackages(): string[];

  /** Check for applications associated with risky patching or piracy tools. */
  getInstalledRiskyPackages(): string[];

  /**
   * Check for custom-ROM-only system apps (updaters, setup wizards, platform
   * packages). Only packages installed with `ApplicationInfo.FLAG_SYSTEM` are
   * returned, so a user-sideloaded copy never counts. Provenance, not root.
   */
  getInstalledCustomRomPackages(): string[];

  /**
   * Returns the installer package recorded for this app, when Android provides
   * one. A missing value is unknown (for example, ADB or system installs), not
   * proof of sideloading.
   */
  getInstallerPackageName(): string | undefined;

  /**
   * Raw user/profile facts for the calling user, as `key=value` pairs joined
   * by `;` (for example `sdk=34;system=0;isolation=0;managed=0;hsum=0;profile=1`),
   * or `unknown`. Keys whose API is missing on the running OS version are
   * omitted. Classified into the public `UserProfile` union by the pure C++
   * `classifyUserProfile()`.
   */
  getUserProfileState(): string;

  /**
   * Whether Developer options are switched on
   * (`Settings.Global.DEVELOPMENT_SETTINGS_ENABLED`, `@Readable` for apps).
   * `undefined` when the setting cannot be read — unknown, never false.
   */
  isDevelopmentSettingsEnabled(): boolean | undefined;
}
