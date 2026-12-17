///
/// CompositeSignals.hpp
///
/// Pure derivation of composite signals: ids that fire only when several
/// independently weak signals co-occur in the same pass. Each input keeps its
/// own low weight; the composite adds the extra weight that only the full
/// combination earns, so no subset can cross `minScore` on its own.
/// Header-only so the host `native-test` build needs no build-file changes.
///

#pragma once

#include "Scoring.hpp"
#include "SignalCatalog.hpp"

#include <algorithm>
#include <string_view>
#include <vector>

namespace margelo::nitro::rootjaildetect {

  namespace detail {
    /// A signal counts as present only when it actually fired: detected and
    /// not an `unavailable` (no-data) marker.
    inline bool hasDetectedSignal(const std::vector<DetectionSignal>& signals,
                                  std::string_view id) noexcept {
      return std::any_of(signals.begin(), signals.end(), [id](const DetectionSignal& signal) {
        return signal.id == id && signal.detected && !signal.unavailable.value_or(false);
      });
    }
  } // namespace detail

  /// `android.composite.dev_clone_sideload`: developer options on, the app in
  /// a cloned/isolated/secondary profile, and an explicit non-Google-Play
  /// installer — all three in the same pass.
  inline bool shouldFireDevCloneSideload(const std::vector<DetectionSignal>& signals) noexcept {
    return detail::hasDetectedSignal(signals, SignalId::ANDROID_SETTINGS_DEVELOPER_OPTIONS) &&
           detail::hasDetectedSignal(signals, SignalId::ANDROID_PROFILE_NON_PRIMARY) &&
           detail::hasDetectedSignal(signals, SignalId::ANDROID_INSTALL_ORIGIN_OTHER);
  }

} // namespace margelo::nitro::rootjaildetect
