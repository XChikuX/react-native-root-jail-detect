///
/// UserProfileResolverTests.cpp
///
/// Fixture coverage for `resolveUserProfile()` — the pure mapping behind the
/// informational `getUserProfile()` getter. Every token the Kotlin edge can
/// emit is pinned, and anything else must collapse to UNKNOWN.
///

#include "UserProfileResolver.hpp"

#include <cassert>
#include <string_view>

using namespace margelo::nitro::rootjaildetect;

void runUserProfileResolverTests() {
  assert(resolveUserProfile("system") == UserProfile::PRIMARY);
  // Headless-system-user devices: a full non-profile user is the main user.
  assert(resolveUserProfile("hsum_full_user") == UserProfile::PRIMARY);
  assert(resolveUserProfile("isolation_profile") == UserProfile::ISOLATION_PROFILE);
  assert(resolveUserProfile("managed_profile") == UserProfile::WORK_PROFILE);
  assert(resolveUserProfile("profile") == UserProfile::OTHER_PROFILE);
  assert(resolveUserProfile("full_user") == UserProfile::SECONDARY_USER);
  assert(resolveUserProfile("non_system") == UserProfile::NON_PRIMARY);
  assert(resolveUserProfile("unknown") == UserProfile::UNKNOWN);

  // Defensive parse: empty, unknown, padded or differently-cased tokens are
  // never promoted to a claim.
  assert(resolveUserProfile("") == UserProfile::UNKNOWN);
  assert(resolveUserProfile("primary") == UserProfile::UNKNOWN);
  assert(resolveUserProfile("SYSTEM") == UserProfile::UNKNOWN);
  assert(resolveUserProfile(" system") == UserProfile::UNKNOWN);
  assert(resolveUserProfile("managed_profile:extra") == UserProfile::UNKNOWN);
}
