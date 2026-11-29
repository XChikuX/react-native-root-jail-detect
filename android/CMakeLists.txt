cmake_minimum_required(VERSION 3.22.1)
project(RootJailDetect LANGUAGES C CXX)

# Standard C++ settings for React Native native libraries.
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Must match `androidCxxLibName` in nitro.json so the generated
# RootJailDetect+autolinking.cmake (which targets this same library) can add
# its generated sources and link dependencies to it.
add_library(
  RootJailDetect
  SHARED
  # Shared, hand-written C++ HybridObject implementations. The generated
  # spec glue and OnLoad registration are pulled in by the autolinking
  # cmake file included below.
  ../cpp/HybridRootJailDetect.cpp
  ../cpp/HybridSecurityWatchdog.cpp
  ../cpp/DeviceRiskAssessment.cpp
  # PR 2: Android scored baseline helpers. Pure parsers live in
  # ProcParsers.cpp / Scoring.hpp; platform-specific probes (filesystem and
  # __system_property_get) live in AndroidProbes.cpp and are compiled under
  # #if defined(__ANDROID__) so the same files are safe to include in a
  # host-side unit-test build later.
  ../cpp/SignalCatalog.cpp
  ../cpp/ProcParsers.cpp
  ../cpp/AndroidProbes.cpp
  ../cpp/AndroidChecks.cpp
  ../cpp/IOSChecks.cpp
  ../cpp/TcpProbe.cpp
  ../cpp/InstallOriginResolver.cpp
  ../cpp/HybridUrlSchemeProbe.cpp
  ../cpp/HybridPackageManagerProbe.cpp
  ../cpp/HybridAppStoreReceiptProbe.cpp
  # JNI_OnLoad entry point for Nitro Modules autolinking
  ../cpp/cpp-adapter.cpp
)

# Hand-written implementations live in cpp/ at the package root.
target_include_directories(
  RootJailDetect
  PRIVATE
  ../cpp
)

# dlsym() lives in libdl.so on Android < 30; libdl remains a forwarding stub
# on API 30+, so linking it is correct across the full minSdk range. Plain
# (non-keyword) signature because the generated autolinking cmake links this
# target with the plain signature too, and CMake requires one style per
# target.
target_link_libraries(RootJailDetect dl)

# The Android NDK injects `-DANDROID` on the compiler command line, which
# collides with the `ANDROID` enumerator in the Nitrogen-generated
# `Platform.hpp` enum (`Platform::ANDROID` -> `Platform::1`). Force-include a
# header that `#undef`s it before any source is compiled. Platform detection
# here uses `__ANDROID__` (with underscores), never the bare `ANDROID` macro,
# so undefining it is safe.
target_compile_options(RootJailDetect PRIVATE
  -include ${CMAKE_SOURCE_DIR}/undef-platform-macros.h
)

# Pull in generated spec sources, include paths, folly flags, and the
# NitroModules + React Native prefab dependencies.
include(${CMAKE_SOURCE_DIR}/../nitrogen/generated/android/RootJailDetect+autolinking.cmake)
