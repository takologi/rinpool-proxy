cmake_minimum_required(VERSION 3.16)
project(rinpool_proxy LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(OpenSSL REQUIRED)

add_executable(rinpool-proxy
  src/main.cpp

  # Vendored RinHash + dependencies (copied from tnn-miner).
  src/crypto/rinhash/rinhash.cpp
  src/crypto/argon2/argon2_core.cpp
  src/crypto/argon2/argon2_fmv.cpp
  src/crypto/argon2/argon2_ref.cpp
  src/crypto/blake2/blake2b.cpp

  # Vendored BLAKE3 (portable path only).
  extern/BLAKE3/c/blake3.c
  extern/BLAKE3/c/blake3_dispatch.c
  extern/BLAKE3/c/blake3_portable.c
)

target_include_directories(rinpool-proxy PRIVATE
  ${CMAKE_CURRENT_LIST_DIR}/include
  ${CMAKE_CURRENT_LIST_DIR}/src
  ${CMAKE_CURRENT_LIST_DIR}/src/crypto
  ${CMAKE_CURRENT_LIST_DIR}/extern
  ${CMAKE_CURRENT_LIST_DIR}/extern/BLAKE3/c
)

target_link_libraries(rinpool-proxy PRIVATE OpenSSL::Crypto)

# Keep BLAKE3 build deterministic and avoid needing platform SIMD/ASM sources.
# Keep Argon2 FMV portable (avoid pulling in SIMD implementations).
target_compile_definitions(rinpool-proxy PRIVATE
  BLAKE3_USE_NEON=0
  BLAKE3_NO_SSE2
  BLAKE3_NO_SSE41
  BLAKE3_NO_AVX2
  BLAKE3_NO_AVX512
  TNN_DISABLE_ARGON2_FMV_SIMD
)

if(UNIX)
  target_compile_options(rinpool-proxy PRIVATE -Wall -Wextra -Wpedantic)
endif()
