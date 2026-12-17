///
/// CompositeSignalsTests.cpp
///
/// Pins `android.composite.dev_clone_sideload`: it fires only when developer
/// options, a scored non-primary profile, and a non-Play installer all fired
/// in the same pass, and — with catalog weights — only the full triple reaches
/// the default `minScore` (40). Any subset must stay below it.
///

#include "CompositeSignals.hpp"
#include "Scoring.hpp"
#include "SignalCatalog.hpp"

#include <cassert>
#include <string_view>
#include <vector>

using namespace margelo::nitro::rootjaildetect;

namespace {

  constexpr double K_DEFAULT_MIN_SCORE = 40.0;

  // Build a fired signal with the catalog's real weight/severity/category.
  DetectionSignal catalogSignal(std::string_view id) {
    const auto spec = lookupSignal(id);
    assert(spec.has_value());
    DetectionSignal signal;
    signal.id = std::string(id);
    signal.platform = platformForSignal(id);
    signal.category = spec->category;
    signal.severity = spec->severity;
    signal.score = spec->score;
    signal.reliability = spec->reliability;
    signal.detected = true;
    return signal;
  }

  // Mirror AndroidChecks: append the composite when the rule fires, then score.
  double scoreWithComposite(std::vector<DetectionSignal> signals) {
    if (shouldFireDevCloneSideload(signals)) {
      signals.push_back(catalogSignal(SignalId::ANDROID_COMPOSITE_DEV_CLONE_SIDELOAD));
    }
    return aggregateSignals(signals).score;
  }

} // namespace

void runCompositeSignalsTests() {
  const DetectionSignal dev = catalogSignal(SignalId::ANDROID_SETTINGS_DEVELOPER_OPTIONS);
  const DetectionSignal profile = catalogSignal(SignalId::ANDROID_PROFILE_NON_PRIMARY);
  const DetectionSignal installer = catalogSignal(SignalId::ANDROID_INSTALL_ORIGIN_OTHER);

  // ---- Catalog weights the threshold math depends on -----------------------
  assert(lookupSignal(SignalId::ANDROID_SETTINGS_DEVELOPER_OPTIONS)->score == 5.0);
  assert(lookupSignal(SignalId::ANDROID_PROFILE_NON_PRIMARY)->score == 5.0);
  assert(lookupSignal(SignalId::ANDROID_INSTALL_ORIGIN_OTHER)->score == 10.0);
  assert(lookupSignal(SignalId::ANDROID_COMPOSITE_DEV_CLONE_SIDELOAD)->score == 20.0);
  assert(lookupSignal(SignalId::ANDROID_COMPOSITE_DEV_CLONE_SIDELOAD)->severity == Severity::MEDIUM);
  assert(platformForSignal(SignalId::ANDROID_COMPOSITE_DEV_CLONE_SIDELOAD) == Platform::ANDROID);

  // ---- Rule: all three, in any order ---------------------------------------
  assert(shouldFireDevCloneSideload({dev, profile, installer}));
  assert(shouldFireDevCloneSideload({installer, dev, profile}));
  assert(!shouldFireDevCloneSideload({}));
  assert(!shouldFireDevCloneSideload({dev, profile}));
  assert(!shouldFireDevCloneSideload({dev, installer}));
  assert(!shouldFireDevCloneSideload({profile, installer}));

  // An unavailable or not-detected marker with the same id is no data.
  {
    DetectionSignal unavailableDev = dev;
    unavailableDev.unavailable = true;
    assert(!shouldFireDevCloneSideload({unavailableDev, profile, installer}));
    DetectionSignal notDetectedProfile = profile;
    notDetectedProfile.detected = false;
    assert(!shouldFireDevCloneSideload({dev, notDetectedProfile, installer}));
  }

  // ---- Threshold: only the full triple reaches the default minScore --------
  assert(scoreWithComposite({dev, profile, installer}) == K_DEFAULT_MIN_SCORE);
  assert(scoreWithComposite({dev}) < K_DEFAULT_MIN_SCORE);
  assert(scoreWithComposite({profile}) < K_DEFAULT_MIN_SCORE);
  assert(scoreWithComposite({installer}) < K_DEFAULT_MIN_SCORE);
  assert(scoreWithComposite({dev, profile}) < K_DEFAULT_MIN_SCORE);
  assert(scoreWithComposite({dev, installer}) < K_DEFAULT_MIN_SCORE);
  assert(scoreWithComposite({profile, installer}) < K_DEFAULT_MIN_SCORE);
  // Duplicate inputs do not substitute for a missing one (per-id dedupe).
  assert(scoreWithComposite({dev, dev, installer, installer}) < K_DEFAULT_MIN_SCORE);

  // The triple's confidence comes from the single MEDIUM composite.
  {
    std::vector<DetectionSignal> signals{dev, profile, installer};
    signals.push_back(catalogSignal(SignalId::ANDROID_COMPOSITE_DEV_CLONE_SIDELOAD));
    assert(aggregateSignals(signals).confidence == Confidence::MEDIUM);
  }
}
