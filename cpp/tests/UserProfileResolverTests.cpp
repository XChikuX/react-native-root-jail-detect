///
/// UserProfileResolverTests.cpp
///
/// Pins how the pure classifier behind `getUserProfile()` handles each input.
/// These fixtures describe CODE behavior for a given set of public-API facts;
/// they say nothing about which user type a particular OEM build actually
/// uses. Device results (model, exact OS build, `dumpsys user` type=, and the
/// example app's "User Profile" card) belong in README.md, recorded as
/// observed.
///
/// Fact strings use the format emitted by the Kotlin edge:
///   sdk=<int>;system=<0|1>[;isolation=<0|1>][;managed=<0|1>][;hsum=<0|1>][;profile=<0|1>]
/// with keys omitted when their API is missing on that OS version.
///

#include "UserProfileResolver.hpp"

#include <cassert>
#include <string_view>

using namespace margelo::nitro::rootjaildetect;

void runUserProfileResolverTests() {
  // ---- Main user ------------------------------------------------------------
  assert(resolveUserProfile("sdk=24;system=1") == UserProfile::PRIMARY);
  assert(resolveUserProfile("sdk=35;system=1") == UserProfile::PRIMARY);

  // ---- A user of type android.os.usertype.profile.CLONE --------------------
  // Through public APIs a clone profile is an unmanaged profile. The user id
  // (commonly 999 on OEM builds) is not an input and cannot change the result.
  // API 33+: isProfile() is available -> other_profile.
  assert(resolveUserProfile("sdk=34;system=0;isolation=0;managed=0;hsum=0;profile=1") ==
         UserProfile::OTHER_PROFILE);
  // API 31-32 (the type is listed in the Android 12 CDD): isProfile() does not
  // exist yet, so the classifier cannot tell it from a secondary user.
  assert(resolveUserProfile("sdk=31;system=0;isolation=0;managed=0;hsum=0") ==
         UserProfile::NON_PRIMARY);

  // ---- A user of type android.os.usertype.full.SECONDARY -------------------
  // Never other_profile: a full user reports isProfile() == false.
  // API 33+: explicitly detected as a secondary user.
  assert(resolveUserProfile("sdk=34;system=0;isolation=0;managed=0;hsum=0;profile=0") ==
         UserProfile::SECONDARY_USER);
  // Below API 33 the fallback is non_primary (not other_profile).
  assert(resolveUserProfile("sdk=32;system=0;isolation=0;managed=0;hsum=0") ==
         UserProfile::NON_PRIMARY);
  assert(resolveUserProfile("sdk=29;system=0;isolation=0") == UserProfile::NON_PRIMARY);

  // ---- Managed (work) profile ----------------------------------------------
  assert(resolveUserProfile("sdk=30;system=0;isolation=0;managed=1") == UserProfile::WORK_PROFILE);
  assert(resolveUserProfile("sdk=34;system=0;isolation=0;managed=1;hsum=0;profile=1") ==
         UserProfile::WORK_PROFILE);
  // API < 30: isManagedProfile() missing; a corporate profile is non_primary.
  assert(resolveUserProfile("sdk=28;system=0;isolation=0") == UserProfile::NON_PRIMARY);

  // ---- Island / Insular / Shelter profile ----------------------------------
  // Detected on any API level; wins over the generic managed classification.
  assert(resolveUserProfile("sdk=26;system=0;isolation=1") == UserProfile::ISOLATION_PROFILE);
  assert(resolveUserProfile("sdk=34;system=0;isolation=1;managed=1;hsum=0;profile=1") ==
         UserProfile::ISOLATION_PROFILE);

  // ---- Headless system user mode (mostly Automotive) -----------------------
  assert(resolveUserProfile("sdk=34;system=0;isolation=0;managed=0;hsum=1;profile=0") ==
         UserProfile::PRIMARY);
  // A profile on an HSUM device is still a profile.
  assert(resolveUserProfile("sdk=34;system=0;isolation=0;managed=0;hsum=1;profile=1") ==
         UserProfile::OTHER_PROFILE);
  // HSUM known but isProfile() unavailable (API 31-32): cannot tell -> fallback.
  assert(resolveUserProfile("sdk=32;system=0;isolation=0;managed=0;hsum=1") ==
         UserProfile::NON_PRIMARY);

  // ---- Missing optional facts are "unknown", never "false" ------------------
  // The DevicePolicyManager service can be absent: no isolation key.
  assert(resolveUserProfile("sdk=34;system=0;managed=0;hsum=0;profile=1") ==
         UserProfile::OTHER_PROFILE);
  // Key order does not matter; unknown future keys are ignored.
  assert(resolveUserProfile("profile=0;hsum=0;managed=0;system=0;sdk=34") ==
         UserProfile::SECONDARY_USER);
  assert(resolveUserProfile("sdk=34;system=0;futurekey=1;profile=1") == UserProfile::OTHER_PROFILE);

  // ---- Malformed / failed probes never become a claim ----------------------
  assert(resolveUserProfile("unknown") == UserProfile::UNKNOWN);
  assert(resolveUserProfile("") == UserProfile::UNKNOWN);
  assert(resolveUserProfile("sdk=34") == UserProfile::UNKNOWN);             // no system
  assert(resolveUserProfile("system=1") == UserProfile::UNKNOWN);           // no sdk
  assert(resolveUserProfile("sdk=x;system=1") == UserProfile::UNKNOWN);
  assert(resolveUserProfile("sdk=34;system=2") == UserProfile::UNKNOWN);
  assert(resolveUserProfile("sdk=34;system=0;profile=yes") == UserProfile::UNKNOWN);
  assert(resolveUserProfile("sdk=34;;system=1") == UserProfile::UNKNOWN);
  assert(resolveUserProfile("sdk=34;system=1;") == UserProfile::UNKNOWN);
  assert(resolveUserProfile("sdk=;system=1") == UserProfile::UNKNOWN);
  assert(resolveUserProfile("=1;sdk=34;system=1") == UserProfile::UNKNOWN);
  assert(resolveUserProfile("sdk=99999999;system=1") == UserProfile::UNKNOWN);
  // Tokens from the previous internal format are not accepted.
  assert(resolveUserProfile("system") == UserProfile::UNKNOWN);
  assert(resolveUserProfile("managed_profile") == UserProfile::UNKNOWN);

  // ---- Parser exposes missing APIs as nullopt -------------------------------
  {
    const UserProfileFacts facts = parseUserProfileFacts("sdk=29;system=0;isolation=0");
    assert(facts.valid && facts.sdk == 29 && !facts.system);
    assert(facts.isolation.has_value() && !*facts.isolation);
    assert(!facts.managed.has_value());
    assert(!facts.hsum.has_value());
    assert(!facts.profile.has_value());
  }

  // ---- Which buckets feed the scored android.profile.non_primary signal ----
  // Clone/isolation/secondary/pre-33 non-primary score; the main user, work
  // profiles, and unknown never do.
  assert(isScoredNonPrimaryProfile(UserProfile::OTHER_PROFILE));
  assert(isScoredNonPrimaryProfile(UserProfile::ISOLATION_PROFILE));
  assert(isScoredNonPrimaryProfile(UserProfile::SECONDARY_USER));
  assert(isScoredNonPrimaryProfile(UserProfile::NON_PRIMARY));
  assert(!isScoredNonPrimaryProfile(UserProfile::PRIMARY));
  assert(!isScoredNonPrimaryProfile(UserProfile::WORK_PROFILE));
  assert(!isScoredNonPrimaryProfile(UserProfile::UNKNOWN));
  // End to end from the raw facts the Kotlin edge emits.
  assert(isScoredNonPrimaryProfile(
    resolveUserProfile("sdk=34;system=0;isolation=0;managed=0;hsum=0;profile=1")));
  assert(!isScoredNonPrimaryProfile(
    resolveUserProfile("sdk=34;system=0;isolation=0;managed=1;hsum=0;profile=1")));
  assert(!isScoredNonPrimaryProfile(resolveUserProfile("sdk=34;system=1")));
  assert(!isScoredNonPrimaryProfile(resolveUserProfile("unknown")));

  // Evidence tokens match the public UserProfile union strings.
  assert(userProfileToken(UserProfile::OTHER_PROFILE) == "other_profile");
  assert(userProfileToken(UserProfile::ISOLATION_PROFILE) == "isolation_profile");
  assert(userProfileToken(UserProfile::SECONDARY_USER) == "secondary_user");
  assert(userProfileToken(UserProfile::NON_PRIMARY) == "non_primary");
  assert(userProfileToken(UserProfile::UNKNOWN) == "unknown");
}
