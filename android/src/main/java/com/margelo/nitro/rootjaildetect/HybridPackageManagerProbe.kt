package com.margelo.nitro.rootjaildetect

import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import android.os.UserManager
import android.provider.Settings
import androidx.annotation.Keep
import com.facebook.proguard.annotations.DoNotStrip
import com.margelo.nitro.NitroModules

/**
 * Android edge HybridObject for PackageManager enumeration of known root packages.
 *
 * This implementation queries the Android PackageManager for installed packages
 * that are commonly associated with root access (Magisk, SuperSU, KingRoot, etc.).
 */
@DoNotStrip
@Keep
class HybridPackageManagerProbe : HybridPackageManagerProbeSpec() {

  override fun getInstalledRootPackages(): Array<String> {
    return queryPackages(knownRootPackages)
  }

  override fun getInstalledHidingPackages(): Array<String> {
    return queryPackages(hostileHidingPackages)
  }

  override fun getInstalledRiskyPackages(): Array<String> {
    return queryPackages(riskyApps)
  }

  override fun getInstalledCustomRomPackages(): Array<String> {
    return querySystemPackages(customRomSystemPackages)
  }

  override fun getUserProfileState(): String {
    // Report raw platform facts only; the pure C++ `classifyUserProfile()`
    // (cpp/UserProfileResolver.hpp) decides the public value so every
    // combination is host-testable. A fact is omitted when its API does not
    // exist on this OS version — the classifier treats that as "not known",
    // never as false. The Android user id (e.g. 999) is deliberately not a
    // fact: it does not identify the user type.
    val context = NitroModules.applicationContext ?: return "unknown"
    return try {
      val userManager = context.getSystemService(Context.USER_SERVICE) as? UserManager
        ?: return "unknown"
      val sdk = Build.VERSION.SDK_INT
      // API levels below were checked against prebuilts/sdk/<N>/public/api:
      // isSystemUser (<=23), isManagedProfile (30), isHeadlessSystemUserMode
      // (31), isProfile (33); DevicePolicyManager.isProfileOwnerApp (<=23).
      val isSystemUser = userManager.isSystemUser
      val facts = StringBuilder("sdk=").append(sdk).append(";system=").append(flag(isSystemUser))
      if (!isSystemUser) {
        val devicePolicyManager =
          context.getSystemService(Context.DEVICE_POLICY_SERVICE) as? DevicePolicyManager
        if (devicePolicyManager != null) {
          val isolation = isolationProfileOwners.any { devicePolicyManager.isProfileOwnerApp(it) }
          facts.append(";isolation=").append(flag(isolation))
        }
        if (sdk >= Build.VERSION_CODES.R) {
          facts.append(";managed=").append(flag(userManager.isManagedProfile))
        }
        if (sdk >= Build.VERSION_CODES.S) {
          facts.append(";hsum=").append(flag(UserManager.isHeadlessSystemUserMode()))
        }
        if (sdk >= Build.VERSION_CODES.TIRAMISU) {
          facts.append(";profile=").append(flag(userManager.isProfile))
        }
      }
      facts.toString()
    } catch (e: SecurityException) {
      "unknown"
    } catch (e: RuntimeException) {
      // Binder failures surface as unchecked exceptions; never a claim.
      "unknown"
    }
  }

  private fun flag(value: Boolean): String = if (value) "1" else "0"

  override fun isDevelopmentSettingsEnabled(): Boolean? {
    // `Settings.Global.DEVELOPMENT_SETTINGS_ENABLED` is annotated `@Readable`
    // in AOSP, so apps targeting S+ may still read it without a permission.
    // It is device-wide, so a clone/secondary profile sees the same value.
    // An absent key means Developer options were never switched on (0).
    val context = NitroModules.applicationContext ?: return null
    return try {
      Settings.Global.getInt(
        context.contentResolver,
        Settings.Global.DEVELOPMENT_SETTINGS_ENABLED,
        0,
      ) != 0
    } catch (e: SecurityException) {
      null
    } catch (e: RuntimeException) {
      // Provider/binder failures are "no data", never a claim.
      null
    }
  }

  // Profile-owner package ids of privacy-isolation apps, read from upstream
  // build files: Island (oasisfeng/island `applicationId`; its "engine"
  // flavor keeps the base id to retain profile ownership), Insular
  // (secure-system/Insular `.fdroid` suffix for its F-Droid/Play flavors),
  // Shelter (PeterCxy/Shelter `applicationId`).
  private val isolationProfileOwners = listOf(
      "com.oasisfeng.island",
      "com.oasisfeng.island.fdroid",
      "net.typeblog.shelter",
    )

  override fun getInstallerPackageName(): String? {
    val context = NitroModules.applicationContext
      ?: throw IllegalStateException("Android application context is unavailable")
    val packageManager = context.packageManager

    val installer = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
      packageManager
        .getInstallSourceInfo(context.packageName)
        .installingPackageName
    } else {
      @Suppress("DEPRECATION")
      packageManager.getInstallerPackageName(context.packageName)
    }
    // Some OEM builds report a blank string instead of null for "no record".
    return installer?.takeIf { it.isNotBlank() }
  }

  private val knownRootPackages = mapOf(
      "com.topjohnwu.magisk" to "Magisk",
      "me.weishu.kernelsu" to "KernelSU",
      // KernelSU forks. Default manager application ids read from upstream
      // manager/app/build.gradle.kts (builds can override via KSU_PACKAGE_NAME).
      "com.rifsxd.ksunext" to "KernelSU Next",
      "com.sukisu.ultra" to "SukiSU Ultra",
      "com.sukisu.nova" to "SukiSU Ultra",
      "me.bmax.apatch" to "APatch",
      "eu.chainfire.supersu" to "SuperSU",
      "com.noshufou.android.su" to "Superuser (ClockworkMod)",
      "com.kingroot.kinguser" to "KingRoot",
      "com.koushikdutta.superuser" to "Superuser (Koush)",
      "com.ramdroid.appquarantine" to "App Quarantine",
      "com.thirdparty.superuser" to "Superuser",
      "com.yellowes.su" to "YellowesSU",
      "com.zhiqupk.root.global" to "ZhiQuPK",
      "com.alephzain.framaroot" to "Framaroot",
      "com.kingo.root" to "KingoRoot",
      "com.smedialink.oneclickroot" to "OneClickRoot",
    )

  private val hostileHidingPackages = mapOf(
      "com.tsng.hidemyapplist" to "Hide My Applist",
      "org.meowcat.edxposed.manager" to "EdXposed Manager",
      "com.solohsu.android.edxp.manager" to "EdXposed Manager",
      "de.robv.android.xposed.installer" to "Xposed Installer",
      "com.saurik.substrate" to "MobileSubstrate",
      "org.lsposed.manager" to "LSPosed Manager",
      "io.github.lsposed.manager" to "LSPosed Manager",
      "com.zachspong.temprootremovejb" to "TempRootRemove",
      "com.amphoras.hidemyroot" to "Hide My Root",
    )

  private val riskyApps = mapOf(
      "com.koushikdutta.rommanager" to "ROM Manager",
      "com.dimonvideo.luckypatcher" to "Lucky Patcher",
      "com.chelpus.luckypatcher" to "Lucky Patcher",
      "com.blackmartalpha" to "BlackMart Alpha",
      "org.blackmart.market" to "BlackMart",
      "com.xmodgame" to "Xmodgames",
      "com.cih.game_cih" to "GameCIH",
      "cc.madkite.freedom" to "Freedom",
      "com.ramdroid.appquarantinepro" to "App Quarantine Pro",
    )

  // Custom-ROM-only system apps. Every id was read from the upstream manifest or
  // gradle namespace. Apps also distributed through Play/F-Droid (GrapheneOS
  // Camera/PDF Viewer/Auditor, F-Droid Etar `ws.xsoh.etar`) are deliberately
  // excluded, and every hit must additionally carry FLAG_SYSTEM.
  private val customRomSystemPackages = mapOf(
      // LineageOS (LineageOS/android_packages_apps_*, android_lineage-sdk).
      // org.lineageos.updater is also shipped by crDroid, DerpFest, AxionOS and
      // ArrowOS forks; org.lineageos.setupwizard by CalyxOS.
      "lineageos.platform" to "LineageOS platform SDK",
      "org.lineageos.lineagesettings" to "LineageOS settings provider",
      "org.lineageos.lineageparts" to "LineageOS Parts",
      "org.lineageos.updater" to "LineageOS Updater",
      "org.lineageos.setupwizard" to "LineageOS Setup Wizard",
      "org.lineageos.jelly" to "LineageOS Jelly",
      "org.lineageos.recorder" to "LineageOS Recorder",
      "org.lineageos.audiofx" to "LineageOS AudioFX",
      "org.lineageos.eleven" to "LineageOS Eleven",
      "org.lineageos.aperture" to "LineageOS Aperture",
      "org.lineageos.glimpse" to "LineageOS Glimpse",
      "org.lineageos.twelve" to "LineageOS Twelve",
      "org.lineageos.etar" to "LineageOS Etar",
      // GrapheneOS; app.seamlessupdate.client is also CalyxOS's updater.
      "app.seamlessupdate.client" to "GrapheneOS/CalyxOS Updater",
      "app.grapheneos.apps" to "GrapheneOS Apps",
      "app.grapheneos.setupwizard" to "GrapheneOS Setup Wizard",
      "app.grapheneos.gmscompat" to "GrapheneOS GmsCompat",
      // Seedvault backup (LineageOS, CalyxOS); platform-signed system app.
      "com.stevesoltys.seedvault" to "Seedvault",
      // /e/OS (gitlab.e.foundation/e/os).
      "foundation.e.apps" to "/e/OS App Lounge",
      "foundation.e.blisslauncher" to "/e/OS BlissLauncher",
      // Other ROM updaters.
      "org.evolution.updater" to "Evolution X Updater",
      "org.evolution.ota" to "Evolution X Updates (legacy)",
      "net.pixelos.ota" to "PixelOS Updater",
      "com.matrixx.updater" to "Project Matrixx Updater",
    )

  private fun querySystemPackages(packages: Map<String, String>): Array<String> {
    val context = NitroModules.applicationContext ?: return emptyArray()
    val packageManager = context.packageManager
    val installedPackages = mutableListOf<String>()
    for ((packageName, _) in packages) {
      try {
        @Suppress("DEPRECATION")
        val info = packageManager.getApplicationInfo(packageName, 0)
        if ((info.flags and ApplicationInfo.FLAG_SYSTEM) != 0) {
          installedPackages.add(packageName)
        }
      } catch (e: PackageManager.NameNotFoundException) {
        // Package not installed, continue
      } catch (e: SecurityException) {
        // Package visibility or host policy can deny the query.
      } catch (e: RuntimeException) {
        // Binder failures must not abort the remaining lookups.
      }
    }
    return installedPackages.toTypedArray()
  }

  private fun queryPackages(packages: Map<String, String>): Array<String> {
    val context = NitroModules.applicationContext ?: return emptyArray()
    val packageManager = context.packageManager
    val installedPackages = mutableListOf<String>()
    for ((packageName, _) in packages) {
      try {
        packageManager.getPackageInfo(packageName, 0)
        installedPackages.add(packageName)
      } catch (e: PackageManager.NameNotFoundException) {
        // Package not installed, continue
      } catch (e: SecurityException) {
        // Package visibility or host policy can deny the query.
      } catch (e: RuntimeException) {
        // Binder failures (dead system server, transaction errors) surface as
        // unchecked exceptions. Inability to query one package is not a
        // detection and must not abort the remaining lookups.
      }
    }
    return installedPackages.toTypedArray()
  }
}
