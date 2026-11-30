///
/// UserProfileResolver.hpp
///
/// Pure mapping from the Kotlin `PackageManagerProbe.getUserProfileState()`
/// token to the public `UserProfile` union. Header-only so the host-side
/// `native-test` build needs no build-file changes (same pattern as
/// `IOSMatchers.hpp`).
///
/// Token producer (Android edge, public SDK APIs only):
///   system            UserManager.isSystemUser()                    (API 17+)
///   isolation_profile DevicePolicyManager.isProfileOwnerApp() for
///                     Island / Insular / Shelter                    (API 21+)
///   managed_profile   UserManager.isManagedProfile()                (API 30+)
///   profile           UserManager.isProfile() && !managed           (API 33+)
///   full_user         !isProfile() on a non-HSUM device             (API 33+)
///   hsum_full_user    !isProfile() and isHeadlessSystemUserMode()   (API 33+)
///   non_system        not the system user, kind unknown (API < 33)
///   unknown           probe failure / no context
///
/// Unknown or malformed tokens resolve to UNKNOWN: inability to inspect is
/// never a claim about the profile.
///

#pragma once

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

  inline UserProfile resolveUserProfile(std::string_view state) noexcept {
    if (state == "system" || state == "hsum_full_user") {
      // On headless-system-user devices the system user never runs apps; a
      // full, non-profile user is the closest public notion of "main".
      return UserProfile::PRIMARY;
    }
    if (state == "isolation_profile") {
      return UserProfile::ISOLATION_PROFILE;
    }
    if (state == "managed_profile") {
      return UserProfile::WORK_PROFILE;
    }
    if (state == "profile") {
      return UserProfile::OTHER_PROFILE;
    }
    if (state == "full_user") {
      return UserProfile::SECONDARY_USER;
    }
    if (state == "non_system") {
      return UserProfile::NON_PRIMARY;
    }
    return UserProfile::UNKNOWN;
  }

} // namespace margelo::nitro::rootjaildetect
