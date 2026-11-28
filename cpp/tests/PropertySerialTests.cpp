///
/// PropertySerialTests.cpp
///
/// Fixture coverage for `parseReadOnlyPropertySerials()` — the pure rule
/// behind the `android.props.ro_modified` hypothesis signal.
///
/// Serial layout (bionic `prop_info`):
///   - bits 24..31: value length
///   - bit 16:      `kLongFlag` (long-value property; skipped)
///   - bits 0..23:  update counter; `Add()` leaves it 0, every `Update()`
///                  writes `(serial + 1) & 0xffffff`
/// AOSP init refuses to update existing `ro.*` properties, so a non-zero
/// counter on an `ro.*` property means a rewrite outside init (resetprop).
///

#include "ProcParsers.hpp"
#include "SignalCatalog.hpp"

#include <cassert>
#include <string_view>

using namespace margelo::nitro::rootjaildetect;

namespace {
  constexpr uint32_t serialFor(uint32_t valueLength, uint32_t counter) {
    return (valueLength << 24) | (counter & 0x00ffffffu);
  }
} // namespace

void runPropertySerialTests() {
  // ---- Clean device: freshly added ro.* properties -> no finding ----------
  {
    const std::vector<PropertySerialSample> clean = {
      {"ro.debuggable", serialFor(1, 0)},
      {"ro.boot.verifiedbootstate", serialFor(5, 0)},
      {"ro.secure", serialFor(1, 0)},
    };
    assert(parseReadOnlyPropertySerials(clean).empty());
  }
  assert(parseReadOnlyPropertySerials({}).empty());

  // ---- One resetprop-style update -> finding with the property name -------
  {
    // Update() from an even serial stores counter 1 (older bionic) or 2
    // (serial |= 1 first); both are non-zero.
    const std::vector<PropertySerialSample> samples = {
      {"ro.debuggable", serialFor(1, 0)},
      {"ro.boot.verifiedbootstate", serialFor(5, 2)},
    };
    const auto findings = parseReadOnlyPropertySerials(samples);
    assert(findings.size() == 1);
    assert(findings.front().signalId == SignalId::ANDROID_PROPS_RO_MODIFIED);
    assert(findings.front().evidence == "ro-modified:ro.boot.verifiedbootstate");
  }
  {
    const std::vector<PropertySerialSample> samples = {{"ro.secure", serialFor(1, 1)}};
    assert(parseReadOnlyPropertySerials(samples).front().evidence == "ro-modified:ro.secure");
  }

  // ---- Several modified -> one finding, names listed in input order -------
  {
    const std::vector<PropertySerialSample> samples = {
      {"ro.debuggable", serialFor(1, 2)},
      {"ro.secure", serialFor(1, 2)},
      {"ro.boot.flash.locked", serialFor(1, 4)},
    };
    const auto findings = parseReadOnlyPropertySerials(samples);
    assert(findings.size() == 1);
    assert(findings.front().evidence ==
           "ro-modified:ro.debuggable,ro.secure,ro.boot.flash.locked");
  }

  // ---- Evidence is capped at four names plus an overflow count ------------
  {
    const std::vector<PropertySerialSample> samples = {
      {"ro.debuggable", serialFor(1, 2)},
      {"ro.secure", serialFor(1, 2)},
      {"ro.adb.secure", serialFor(1, 2)},
      {"ro.boot.flash.locked", serialFor(1, 2)},
      {"ro.boot.verifiedbootstate", serialFor(5, 2)},
      {"ro.boot.vbmeta.device_state", serialFor(6, 2)},
    };
    assert(parseReadOnlyPropertySerials(samples).front().evidence ==
           "ro-modified:ro.debuggable,ro.secure,ro.adb.secure,ro.boot.flash.locked,+2");
  }

  // ---- Duplicate samples are reported once ---------------------------------
  {
    const std::vector<PropertySerialSample> samples = {
      {"ro.secure", serialFor(1, 2)},
      {"ro.secure", serialFor(1, 2)},
    };
    assert(parseReadOnlyPropertySerials(samples).front().evidence == "ro-modified:ro.secure");
  }

  // ---- Skipped: long-value properties (kLongFlag, bit 16) -----------------
  {
    const std::vector<PropertySerialSample> samples = {
      {"ro.boot.vbmeta.digest", (60u << 24) | (1u << 16)},
    };
    assert(parseReadOnlyPropertySerials(samples).empty());
  }

  // ---- Skipped: non-ro.* properties update legitimately -------------------
  {
    const std::vector<PropertySerialSample> samples = {
      {"persist.sys.locale", serialFor(5, 8)},
      {"sys.boot_completed", serialFor(1, 2)},
      {"vendor.boot.verifiedbootstate", serialFor(5, 2)},
      {"rox.not.readonly", serialFor(1, 2)},
    };
    assert(parseReadOnlyPropertySerials(samples).empty());
  }

  // ---- Skipped: __system_property_serial() error sentinel -----------------
  {
    const std::vector<PropertySerialSample> samples = {{"ro.debuggable", 0xffffffffu}};
    assert(parseReadOnlyPropertySerials(samples).empty());
  }

  // ---- Watchlist hygiene ----------------------------------------------------
  // Every watched name is an ro.* property (the rule ignores anything else),
  // and build-identity props that custom-ROM vendor_init rewrites stay out.
  for (const std::string_view name : READ_ONLY_PROPERTY_WATCHLIST) {
    assert(name.substr(0, 3) == "ro.");
    assert(name != "ro.build.fingerprint");
    assert(name.substr(0, 11) != "ro.product.");
    assert(name != "ro.build.version.security_patch");
  }

  // ---- Catalog: hypothesis weight, below the 0.8 evidence bar --------------
  {
    const auto spec = lookupSignal(SignalId::ANDROID_PROPS_RO_MODIFIED);
    assert(spec.has_value());
    assert(spec->severity == Severity::LOW);
    assert(spec->score == 10.0);
    assert(spec->category == SignalCategory::PROPERTY);
    assert(spec->reliability < 0.8);
  }
}
