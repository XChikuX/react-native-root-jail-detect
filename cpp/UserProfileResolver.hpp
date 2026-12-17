///
/// UserProfileResolver.hpp
///
/// Pure classification behind the informational `getUserProfile()` getter.
/// The Kotlin `PackageManagerProbe.getUserProfileState()` edge reports raw
/// public-API facts as `key=value` pairs joined by `;`; this header parses and
/// classifies them so every combination is host-testable. Header-only so the
/// host `native-test` build needs no build-file changes (same pattern as
/// `IOSMatchers.hpp`).
///
/// Facts (a key is omitted when its API does not exist on the OS version):
///   sdk        Build.VERSION.SDK_INT                                 required
///   system     UserManager.isSystemUser()            (API 17+)       required
///   isolation  DevicePolicyManager.isProfileOwnerApp() for Island /
///              Insular / Shelter                       (API 21+)
///   managed    UserManager.isManagedProfile()          (API 30+)
///   hsum       UserManager.isHeadlessSystemUserMode()  (API 31+)
///   profile    UserManager.isProfile()                 (API 33+)
///
/// The Android user id (e.g. 999) is deliberately not an input: it does not
/// identify the user type. AOSP defines `android.os.usertype.profile.CLONE`,
/// but OEMs ship their own app-cloning customizations, so classification uses
/// only what the public APIs report. Malformed input resolves to UNKNOWN:
/// inability to inspect is never a claim about the profile.
///

#pragma once

#include <optional>
#include <string_view>

#if defined(ROOTJAILDETECT_HOST_TEST)
// Host-side fixture builds cannot resolve the nitrogen-generated
// `UserProfile.hpp` (it pulls in NitroModules/jsi). Same stand-in pattern as
// `InstallOriginResolver.hpp`; values mirror nitrogen/generated/shared/c++/
// UserProfile.hpp exactly.
namespace margelo::nitro::rootjaildetect {
  enum class UserProfile {
    UNKNOWN = 0,
    PRIMARY = 1,
    WORK_PROFILE = 2,
    ISOLATION_PROFILE = 3,
    OTHER_PROFILE = 4,
    SECONDARY_USER = 5,
    NON_PRIMARY = 6,
  };
}
#else
#include "UserProfile.hpp"
#endif

namespace margelo::nitro::rootjaildetect {

  /// Parsed public-API facts. `std::nullopt` means "API unavailable on this
  /// OS version" and is never treated as `false`.
  struct UserProfileFacts final {
    bool valid = false;
    int sdk = 0;
    bool system = false;
    std::optional<bool> isolation;
    std::optional<bool> managed;
    std::optional<bool> hsum;
    std::optional<bool> profile;
  };

  inline UserProfileFacts parseUserProfileFacts(std::string_view input) noexcept {
    UserProfileFacts facts;
    bool haveSdk = false;
    bool haveSystem = false;
    size_t pos = 0;
    while (pos <= input.size()) {
      size_t end = input.find(';', pos);
      if (end == std::string_view::npos) {
        end = input.size();
      }
      const std::string_view pair = input.substr(pos, end - pos);
      const size_t eq = pair.find('=');
      if (pair.empty() || eq == std::string_view::npos || eq == 0 || eq + 1 >= pair.size()) {
        return {};
      }
      const std::string_view key = pair.substr(0, eq);
      const std::string_view value = pair.substr(eq + 1);
      if (key == "sdk") {
        int sdk = 0;
        for (const char c : value) {
          if (c < '0' || c > '9' || sdk > 1000) {
            return {};
          }
          sdk = sdk * 10 + (c - '0');
        }
        facts.sdk = sdk;
        haveSdk = true;
      } else {
        if (value != "0" && value != "1") {
          return {};
        }
        const bool flag = value == "1";
        if (key == "system") {
          facts.system = flag;
          haveSystem = true;
        } else if (key == "isolation") {
          facts.isolation = flag;
        } else if (key == "managed") {
          facts.managed = flag;
        } else if (key == "hsum") {
          facts.hsum = flag;
        } else if (key == "profile") {
          facts.profile = flag;
        }
        // Unknown flag keys are ignored for forward compatibility.
      }
      if (end == input.size()) {
        break;
      }
      pos = end + 1;
    }
    facts.valid = haveSdk && haveSystem;
    return facts;
  }

  inline UserProfile classifyUserProfile(const UserProfileFacts& facts) noexcept {
    if (!facts.valid) {
      return UserProfile::UNKNOWN;
    }
    if (facts.system) {
      return UserProfile::PRIMARY;
    }
    if (facts.isolation.value_or(false)) {
      return UserProfile::ISOLATION_PROFILE;
    }
    if (facts.managed.value_or(false)) {
      return UserProfile::WORK_PROFILE;
    }
    if (facts.profile.has_value()) {
      if (*facts.profile) {
        // Any unmanaged profile, e.g. a user of type
        // android.os.usertype.profile.CLONE, or Private Space.
        return UserProfile::OTHER_PROFILE;
      }
      // A full user. On headless-system-user devices the system user never
      // runs apps, so a full non-profile user is the closest public notion of
      // "main"; elsewhere it is a secondary user (e.g. a user of type
      // android.os.usertype.full.SECONDARY).
      return facts.hsum.value_or(false) ? UserProfile::PRIMARY : UserProfile::SECONDARY_USER;
    }
    // Not the system user, but `isProfile()` is unavailable (API < 33), so a
    // profile and a secondary full user cannot be told apart.
    return UserProfile::NON_PRIMARY;
  }

  /// Whether a resolved profile counts toward the scored
  /// `android.profile.non_primary` signal: the app runs somewhere other than
  /// the device owner's main profile in a way typical of app cloning or
  /// isolation (OEM parallel apps / clone profiles, Island/Insular/Shelter,
  /// secondary users, and the pre-API-33 `NON_PRIMARY` bucket). Work profiles
  /// are excluded on purpose: they are ordinary enterprise deployments, and
  /// MDM-pushed apps routinely have a non-Play installer. `UNKNOWN` never
  /// counts.
  inline bool isScoredNonPrimaryProfile(UserProfile profile) noexcept {
    switch (profile) {
      case UserProfile::ISOLATION_PROFILE:
      case UserProfile::OTHER_PROFILE:
      case UserProfile::SECONDARY_USER:
      case UserProfile::NON_PRIMARY:
        return true;
      default:
        return false;
    }
  }

  /// Stable evidence token for a resolved profile (matches the public
  /// `UserProfile` union strings).
  inline std::string_view userProfileToken(UserProfile profile) noexcept {
    switch (profile) {
      case UserProfile::PRIMARY: return "primary";
      case UserProfile::WORK_PROFILE: return "work_profile";
      case UserProfile::ISOLATION_PROFILE: return "isolation_profile";
      case UserProfile::OTHER_PROFILE: return "other_profile";
      case UserProfile::SECONDARY_USER: return "secondary_user";
      case UserProfile::NON_PRIMARY: return "non_primary";
      default: return "unknown";
    }
  }

  inline UserProfile resolveUserProfile(std::string_view state) noexcept {
    return classifyUserProfile(parseUserProfileFacts(state));
  }

} // namespace margelo::nitro::rootjaildetect
