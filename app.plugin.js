/**
 * Expo config plugin for @psync/anti-jailbreak.
 *
 * The module autolinks through React Native. This plugin adds:
 *   - narrowly scoped Android package visibility for known root-management apps;
 *   - `LSApplicationQueriesSchemes` entries for the default iOS URL-scheme
 *     probe list (`cydia`, `sileo`, `zbra`, `filza`).
 * It never requests `QUERY_ALL_PACKAGES`.
 *
 * `@expo/config-plugins` is an optional peer dependency. The plugin is loaded
 * exclusively by the Expo prebuild pipeline, which always provides it as a
 * transitive dependency of `expo`. Bare React Native apps (without Expo) never
 * load this file; npm should still flag it as a soft requirement.
 */
function withAntiJailbreak(config, props = {}) {
  // `require` lazily so require-time resolution happens only inside Expo
  // prebuild, never in the bare-app build.
  const {
    withAndroidManifest,
    withInfoPlist,
  } = require('@expo/config-plugins');

  // Default iOS schemes, matching the C++ runner defaults. Hosts can pass
  // `urlSchemes: []` to skip adding any schemes, or a custom list to merge.
  const urlSchemes = Array.isArray(props.urlSchemes)
    ? props.urlSchemes
    : ['cydia', 'sileo', 'zbra', 'filza'];

  // `LSApplicationQueriesSchemes` cap: 50 entries for apps linked on iOS 15+,
  // reduced to 25 for apps linked on iOS 27+. `canOpenURL` itself remains
  // available (no deprecation in the current UIKit SDK). The prebuild pipeline
  // cannot know which SDK the host app will link against, so the default stays
  // at the historical 50 and hosts targeting iOS 27+ should pass
  // `schemeCap: 25`. The cap is shared with the host app's own queries.
  const schemeCap =
    typeof props.schemeCap === 'number' && props.schemeCap > 0
      ? Math.floor(props.schemeCap)
      : 50;

  let modified = withAndroidManifest(config, (mod) => {
    const manifest = mod.modResults.manifest;
    const queries = manifest.queries ?? [];
    const packages = new Set([
      'com.topjohnwu.magisk',
      'me.weishu.kernelsu',
      'com.rifsxd.ksunext',
      'com.sukisu.ultra',
      'com.sukisu.nova',
      'me.bmax.apatch',
      'eu.chainfire.supersu',
      'com.noshufou.android.su',
      'com.kingroot.kinguser',
      'com.koushikdutta.superuser',
      'com.ramdroid.appquarantine',
      'org.lsposed.manager',
      'io.github.lsposed.manager',
      'com.tsng.hidemyapplist',
      'de.robv.android.xposed.installer',
      'org.meowcat.edxposed.manager',
      'com.solohsu.android.edxp.manager',
      'com.saurik.substrate',
      'com.zachspong.temprootremovejb',
      'com.amphoras.hidemyroot',
      'com.thirdparty.superuser',
      'com.yellowes.su',
      'com.zhiqupk.root.global',
      'com.alephzain.framaroot',
      'com.kingo.root',
      'com.smedialink.oneclickroot',
      'com.koushikdutta.rommanager',
      'com.dimonvideo.luckypatcher',
      'com.chelpus.luckypatcher',
      'com.blackmartalpha',
      'org.blackmart.market',
      'com.xmodgame',
      'com.cih.game_cih',
      'cc.madkite.freedom',
      'com.ramdroid.appquarantinepro',
      // Custom-ROM system apps (provenance; FLAG_SYSTEM enforced in code).
      'lineageos.platform',
      'org.lineageos.lineagesettings',
      'org.lineageos.lineageparts',
      'org.lineageos.updater',
      'org.lineageos.setupwizard',
      'org.lineageos.jelly',
      'org.lineageos.recorder',
      'org.lineageos.audiofx',
      'org.lineageos.eleven',
      'org.lineageos.aperture',
      'org.lineageos.glimpse',
      'org.lineageos.twelve',
      'org.lineageos.etar',
      'app.seamlessupdate.client',
      'app.grapheneos.apps',
      'app.grapheneos.setupwizard',
      'app.grapheneos.gmscompat',
      'com.stevesoltys.seedvault',
      'foundation.e.apps',
      'foundation.e.blisslauncher',
      'org.evolution.updater',
      'org.evolution.ota',
      'net.pixelos.ota',
      'com.matrixx.updater',
    ]);

    const existing = new Set(
      queries.flatMap((query) =>
        (query.package ?? []).map((entry) => entry.$?.['android:name'])
      )
    );
    const missing = [...packages]
      .filter((packageName) => !existing.has(packageName))
      .map((packageName) => ({ $: { 'android:name': packageName } }));

    if (missing.length > 0) {
      queries.push({ package: missing });
      manifest.queries = queries;
    }
    return mod;
  });

  if (urlSchemes.length > 0) {
    modified = withInfoPlist(modified, (mod) => {
      const infoPlist = mod.modResults;
      const existing = new Set(infoPlist.LSApplicationQueriesSchemes ?? []);
      // Detection schemes go first: Info.plist caps are shared with the host
      // app, and truncation keeps only the first `schemeCap` entries. Putting
      // the host's schemes first used to silently drop every jailbreak-store
      // check once the host was near the cap.
      const merged = [
        ...urlSchemes.filter((scheme) => !existing.has(scheme)),
        ...existing,
      ];
      if (merged.length > schemeCap) {
        console.warn(
          `[@psync/anti-jailbreak] LSApplicationQueriesSchemes would exceed the ${schemeCap}-entry cap ` +
            '(50 for apps linked on iOS 15+, 25 for apps linked on iOS 27+ — pass `schemeCap` to override). ' +
            `Only the first ${schemeCap} entries are effective; the library's jailbreak-store schemes are kept first, so trailing host schemes will silently return false from canOpenURL.`
        );
      }
      infoPlist.LSApplicationQueriesSchemes = merged.slice(0, schemeCap);
      return mod;
    });
  }

  return modified;
}

module.exports = withAntiJailbreak;
