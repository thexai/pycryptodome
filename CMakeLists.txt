cmake_minimum_required(VERSION 3.15)

project(pycryptodome VERSION 4.8.1 LANGUAGES C)

option(SEPARATE_NAMESPACE "Install as Cryptodome instead of Crypto" OFF)
option(NO_EC_TABLES "Build the elliptic curves without the precomputed tables of the generator" OFF)

set(NAMESPACE Crypto)
if(SEPARATE_NAMESPACE)
  set(NAMESPACE Cryptodome)
endif()

find_package(python REQUIRED NO_MODULE)

include(CheckIncludeFile)
include(CheckSymbolExists)
include(CheckCSourceCompiles)
include(TestBigEndian)

check_symbol_exists(_X86_ "Windows.h" _X86_)
check_symbol_exists(_AMD64_ "Windows.h" _AMD64_)
check_symbol_exists(_ARM_ "Windows.h" _ARM_)
check_symbol_exists(_ARM64_ "Windows.h" _ARM64_)

message("_X86 ${_X86_} _AMD64_ ${_AMD64_} _ARM_ ${_ARM_} _ARM64_ ${_ARM64_}")
if(CMAKE_SIZEOF_VOID_P EQUAL 4 AND _X86_)
  set(CMAKE_REQUIRED_FLAGS "${CMAKE_REQUIRED_FLAGS} /arch:SSE2")
endif()

# ---------------------------------------------------------------------------
# Platform features (same checks as compiler_opt.py)
# ---------------------------------------------------------------------------
CHECK_INCLUDE_FILE(stdint.h HAVE_STDINT_H)
TEST_BIG_ENDIAN(PYCRYPTO_BIG_ENDIAN)
math(EXPR SYS_BITS "${CMAKE_SIZEOF_VOID_P} * 8")

check_c_source_compiles("
  int main(void) { __uint128_t x; (void)x; return 0; }"
  HAVE_UINT128)

check_c_source_compiles("
  #include <intrin.h>
  int main(void) { int a = 0, b[4]; __cpuid(b, a); return a; }"
  HAVE_INTRIN_H)

check_c_source_compiles("
  #include <cpuid.h>
  int main(void) { unsigned int eax, ebx, ecx, edx; __get_cpuid(1, &eax, &ebx, &ecx, &edx); return eax; }"
  HAVE_CPUID_H)

check_c_source_compiles("
  #include <stdlib.h>
  int main(void) { void *p; return posix_memalign(&p, 16, 101) == 0; }"
  HAVE_POSIX_MEMALIGN)
if(NOT HAVE_POSIX_MEMALIGN)
  check_c_source_compiles("
    #include <malloc.h>
    int main(void) { void *p = memalign(16, 101); return p != (void*)0; }"
    HAVE_MEMALIGN)
endif()

set(SSE2_SOURCE "
  int main(void) { __m128i r0; int mask; r0 = _mm_set1_epi32(0); mask = _mm_movemask_epi8(r0); return mask; }")
check_c_source_compiles("#include <intrin.h>\n${SSE2_SOURCE}" HAVE_SSE2_INTRIN_H)

# AES-NI
check_c_source_compiles("
  #include <wmmintrin.h>
  #include <string.h>
  __m128i f(__m128i x, __m128i y) { return _mm_aesenc_si128(x, y); }
  int main(void) { int ret; __m128i x; memset(&x, 0, sizeof(x)); x = f(x, x); memcpy(&ret, &x, sizeof(ret)); return ret; }"
  HAVE_AESNI)

# CLMUL
check_c_source_compiles("
  #include <wmmintrin.h>
  #include <tmmintrin.h>
  __m128i f(__m128i x, __m128i y) { return _mm_clmulepi64_si128(x, y, 0x00); }
  __m128i g(__m128i a) { __m128i mask = _mm_set_epi8(0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15); return _mm_shuffle_epi8(a, mask); }
  int main(void) { return 0; }"
  HAVE_CLMUL)

# SHA-NI
check_c_source_compiles("
  #include <immintrin.h>
  #include <string.h>
  __m128i f(__m128i a, __m128i b, __m128i k) {
    __m128i x = _mm_sha256rnds2_epu32(a, b, k);
    x = _mm_sha256msg2_epu32(_mm_sha256msg1_epu32(x, a), b);
    return _mm_blend_epi16(_mm_alignr_epi8(x, a, 8), b, 0xF0);
  }
  int main(void) { int ret; __m128i x = _mm_set1_epi32(1); x = f(x, x, x); memcpy(&ret, &x, sizeof(ret)); return ret; }"
  HAVE_SHA_NI)

# ARMv8 Cryptography Extensions (AES, PMULL and SHA-256) - 64-bit ARM only
if(_ARM64_)
  check_c_source_compiles("
    #include <arm_neon.h>
    #include <stdint.h>
    #include <string.h>
    uint8x16_t f(uint8x16_t x, uint8x16_t k) { x = vaesmcq_u8(vaeseq_u8(x, k)); return vaesimcq_u8(vaesdq_u8(x, k)); }
    uint64x2_t g(uint64x2_t a, uint64x2_t b) {
      uint64x2_t lo, hi;
    #if defined(_MSC_VER) && !defined(__clang__)
      lo = vmull_p64(vget_low_u64(a), vget_low_u64(b));
      hi = vmull_high_p64(a, b);
    #else
      lo = vreinterpretq_u64_p128(vmull_p64((poly64_t)vgetq_lane_u64(a, 0), (poly64_t)vgetq_lane_u64(b, 0)));
      hi = vreinterpretq_u64_p128(vmull_high_p64(vreinterpretq_p64_u64(a), vreinterpretq_p64_u64(b)));
    #endif
      return veorq_u64(lo, vextq_u64(hi, hi, 1));
    }
    uint32x4_t h(uint32x4_t a, uint32x4_t b) { a = vsha256su1q_u32(vsha256su0q_u32(a, b), a, b); return vsha256h2q_u32(vsha256hq_u32(a, b, a), b, a); }
    int main(void) {
      int ret; uint8x16_t x; uint64x2_t y;
      x = vdupq_n_u8(1); x = f(x, x);
      y = vreinterpretq_u64_u8(x); y = g(y, y);
      y = vreinterpretq_u64_u32(h(vreinterpretq_u32_u64(y), vreinterpretq_u32_u64(y)));
      memcpy(&ret, &y, sizeof(ret)); return ret;
    }"
    HAVE_ARMV8_CRYPTO)

  # SHA-512 instructions of ARMv8.2
  check_c_source_compiles("
    #include <arm_neon.h>
    #include <stdint.h>
    #include <string.h>
    uint64x2_t f(uint64x2_t a, uint64x2_t b) { a = vsha512su1q_u64(vsha512su0q_u64(a, b), a, b); return vsha512h2q_u64(vsha512hq_u64(a, b, a), b, a); }
    int main(void) { int ret; uint64x2_t x = vdupq_n_u64(1); x = f(x, x); memcpy(&ret, &x, sizeof(ret)); return ret; }"
    HAVE_ARMV8_SHA512)
endif()

# AVX2/BMI1/BMI2 and BMI2/ADX modules need gcc/clang options and cpuid.h:
# they are not available with MSVC (cl.exe), same as setup.py.
if(HAVE_CPUID_H)
  set(CMAKE_REQUIRED_FLAGS_SAVE "${CMAKE_REQUIRED_FLAGS}")
  set(CMAKE_REQUIRED_FLAGS "${CMAKE_REQUIRED_FLAGS_SAVE} -mavx2 -mbmi -mbmi2")
  check_c_source_compiles("
    #include <immintrin.h>
    #include <stdint.h>
    #include <string.h>
    __m256i f(__m256i x, __m256i y) { __m256i z = _mm256_andnot_si256(x, y); return _mm256_xor_si256(_mm256_slli_epi64(z, 1), _mm256_srli_epi64(z, 63)); }
    uint64_t g(uint64_t x, uint64_t y) { return _andn_u64(x, y) ^ _bzhi_u64(x, 7); }
    int main(void) { int ret; __m256i x = _mm256_set1_epi64x(1); x = f(x, x); memcpy(&ret, &x, sizeof(ret)); return ret + (int)g(3, 5); }"
    HAVE_AVX2_BMI2)

  set(CMAKE_REQUIRED_FLAGS "${CMAKE_REQUIRED_FLAGS_SAVE} -mbmi2 -madx")
  check_c_source_compiles("
    #include <stdint.h>
    #if !defined(__x86_64__)
    #error Only for x86-64
    #endif
    int main(void) {
      uint64_t lo, hi, x = 3, y = 5;
      __asm__ volatile (\"xor %%r8d, %%r8d\\n\\tmulx %[y], %[lo], %[hi]\\n\\tadcx %%r8, %[lo]\\n\\tadox %%r8, %[hi]\\n\\t\"
        : [lo] \"=&r\" (lo), [hi] \"=&r\" (hi) : \"d\" (x), [y] \"r\" (y) : \"r8\", \"cc\");
      return (int)(lo + hi) - 15;
    }"
    HAVE_BMI2_ADX)
  set(CMAKE_REQUIRED_FLAGS "${CMAKE_REQUIRED_FLAGS_SAVE}")
endif()

# ---------------------------------------------------------------------------
# Extension modules
# ---------------------------------------------------------------------------
set(CRYPTO_HASH)
set(CRYPTO_CIPHER)
set(CRYPTO_UTIL)
set(CRYPTO_PROTOCOL)
set(CRYPTO_PUBLICKEY)
set(CRYPTO_MATH)

# crypto_module(<name> <HASH|CIPHER|UTIL|PROTOCOL|PUBLICKEY|MATH> <sources>...)
macro(crypto_module NAME GROUP)
  add_library(${NAME} SHARED)
  foreach(SRC ${ARGN})
    target_sources(${NAME} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src/${SRC})
  endforeach()
  list(APPEND CRYPTO_${GROUP} ${NAME})
endmacro()

# Hash functions
crypto_module(_MD2 HASH MD2.c)
crypto_module(_MD4 HASH MD4.c)
crypto_module(_MD5 HASH MD5.c)
crypto_module(_SHA1 HASH SHA1.c)
crypto_module(_SHA224 HASH SHA224.c)
crypto_module(_SHA256 HASH SHA256.c)
crypto_module(_SHA384 HASH SHA384.c)
crypto_module(_SHA512 HASH SHA512.c)
crypto_module(_RIPEMD160 HASH RIPEMD160.c)
crypto_module(_keccak HASH keccak.c)
crypto_module(_k12 HASH k12.c)
crypto_module(_BLAKE2b HASH blake2b.c)
crypto_module(_BLAKE2s HASH blake2s.c)
crypto_module(_ghash_portable HASH ghash_portable.c)
if((HAVE_CPUID_H OR HAVE_INTRIN_H) AND HAVE_SHA_NI)
  crypto_module(_SHA224_shani HASH SHA224_shani.c)
  crypto_module(_SHA256_shani HASH SHA256_shani.c)
endif()
if(HAVE_ARMV8_CRYPTO)
  crypto_module(_SHA224_armv8 HASH SHA224_armv8.c)
  crypto_module(_SHA256_armv8 HASH SHA256_armv8.c)
  crypto_module(_ghash_pmull HASH ghash_pmull.c)
endif()
if(HAVE_ARMV8_SHA512)
  crypto_module(_SHA384_armv8 HASH SHA384_armv8.c)
  crypto_module(_SHA512_armv8 HASH SHA512_armv8.c)
endif()
if((HAVE_CPUID_H OR HAVE_INTRIN_H) AND HAVE_CLMUL)
  crypto_module(_ghash_clmul HASH ghash_clmul.c)
  target_compile_definitions(_ghash_clmul PRIVATE HAVE_WMMINTRIN_H HAVE_TMMINTRIN_H)
endif()
if(HAVE_AVX2_BMI2)
  crypto_module(_keccak_avx2_bmi2 HASH keccak_avx2_bmi2.c)
  crypto_module(_k12_avx2_bmi2 HASH k12_avx2_bmi2.c)
endif()

# MACs
crypto_module(_poly1305 HASH poly1305.c)

# Ascon hash and XOFs
crypto_module(_ascon HASH ascon_hash.c)

# Block encryption algorithms
crypto_module(_raw_aes CIPHER AES.c)
if((HAVE_CPUID_H OR HAVE_INTRIN_H) AND HAVE_AESNI)
  crypto_module(_raw_aesni CIPHER AESNI.c)
endif()
if(HAVE_ARMV8_CRYPTO)
  crypto_module(_raw_aes_armv8 CIPHER AES_armv8.c)
endif()

# AEGIS (AEAD)
crypto_module(_raw_aegis CIPHER aegis_portable.c)
if((HAVE_CPUID_H OR HAVE_INTRIN_H) AND HAVE_AESNI)
  crypto_module(_raw_aegis_aesni CIPHER aegis_aesni.c)
endif()
if(HAVE_ARMV8_CRYPTO)
  crypto_module(_raw_aegis_armv8 CIPHER aegis_armv8.c)
endif()

# Ascon (AEAD)
crypto_module(_raw_ascon CIPHER ascon_aead.c)
crypto_module(_raw_arc2 CIPHER ARC2.c)
crypto_module(_raw_blowfish CIPHER blowfish.c)
crypto_module(_raw_eksblowfish CIPHER blowfish_eks.c)
crypto_module(_raw_cast CIPHER CAST.c)
crypto_module(_raw_des CIPHER DES.c)
crypto_module(_raw_des3 CIPHER DES3.c)
crypto_module(_pkcs1_decode CIPHER pkcs1_decode.c)

# Chaining modes
crypto_module(_raw_ecb CIPHER raw_ecb.c)
crypto_module(_raw_cbc CIPHER raw_cbc.c)
crypto_module(_raw_cfb CIPHER raw_cfb.c)
crypto_module(_raw_ofb CIPHER raw_ofb.c)
crypto_module(_raw_ctr CIPHER raw_ctr.c)
crypto_module(_raw_ocb CIPHER raw_ocb.c)
crypto_module(_raw_xts CIPHER raw_xts.c)

# Stream ciphers
crypto_module(_ARC4 CIPHER ARC4.c)
crypto_module(_Salsa20 CIPHER Salsa20.c)
crypto_module(_chacha20 CIPHER chacha20.c)
if(HAVE_AVX2_BMI2)
  crypto_module(_Salsa20_avx2_bmi2 CIPHER Salsa20_avx2_bmi2.c)
  crypto_module(_chacha20_avx2_bmi2 CIPHER chacha20_avx2_bmi2.c)
endif()

# Others
crypto_module(_scrypt PROTOCOL scrypt.c)
crypto_module(_argon2_core PROTOCOL argon2.c)
if(HAVE_AVX2_BMI2)
  crypto_module(_argon2_core_avx2_bmi2 PROTOCOL argon2_avx2_bmi2.c)
endif()

# Utility modules (_cpuid_c is required on every architecture since 4.x)
crypto_module(_strxor UTIL strxor.c)
crypto_module(_base64 UTIL base64.c)
crypto_module(_cpuid_c UTIL cpuid.c)

# ECC (_ec_nat replaces _ec_ws, _curve448 and _ed448)
crypto_module(_ec_nat PUBLICKEY ec_nat_module.c)
crypto_module(_curve25519 PUBLICKEY curve25519.c)
crypto_module(_ed25519 PUBLICKEY ed25519.c)
if(HAVE_BMI2_ADX)
  crypto_module(_ec_nat_bmi2_adx PUBLICKEY ec_nat_bmi2_adx.c)
endif()

# Post-quantum
crypto_module(_mldsa PUBLICKEY mldsa.c)
crypto_module(_mlkem PUBLICKEY mlkem.c)
if(HAVE_AVX2_BMI2)
  crypto_module(_mldsa_avx2_bmi2 PUBLICKEY mldsa_avx2_bmi2.c)
  crypto_module(_mlkem_avx2_bmi2 PUBLICKEY mlkem_avx2_bmi2.c)
endif()
crypto_module(_slhdsa PUBLICKEY slhdsa.c)
if((HAVE_CPUID_H OR HAVE_INTRIN_H) AND HAVE_SHA_NI)
  crypto_module(_slhdsa_shani PUBLICKEY slhdsa_shani.c)
endif()
if(HAVE_AVX2_BMI2)
  crypto_module(_slhdsa_avx2_bmi2 PUBLICKEY slhdsa_avx2_bmi2.c)
endif()
if(HAVE_ARMV8_CRYPTO)
  crypto_module(_slhdsa_armv8 PUBLICKEY slhdsa_armv8.c)
endif()

# Math (_nat replaces _modexp)
crypto_module(_nat MATH nat.c nat_div.c nat_mod.c nat_gcd.c nat_prime.c)
if(HAVE_BMI2_ADX)
  crypto_module(_nat_bmi2_adx MATH nat_bmi2_adx.c)
endif()

# Module-specific compiler options
if(HAVE_AVX2_BMI2)
  foreach(CRYPTO_LIB _keccak_avx2_bmi2 _k12_avx2_bmi2 _Salsa20_avx2_bmi2 _chacha20_avx2_bmi2 _mldsa_avx2_bmi2 _mlkem_avx2_bmi2 _slhdsa_avx2_bmi2 _argon2_core_avx2_bmi2)
    target_compile_options(${CRYPTO_LIB} PRIVATE -mavx2 -mbmi -mbmi2)
  endforeach()
endif()
if(HAVE_BMI2_ADX)
  foreach(CRYPTO_LIB _nat_bmi2_adx _ec_nat_bmi2_adx)
    target_compile_options(${CRYPTO_LIB} PRIVATE -mbmi2 -madx)
  endforeach()
endif()
if(NO_EC_TABLES)
  foreach(CRYPTO_LIB _ed25519 _ec_nat _ec_nat_bmi2_adx)
    if(TARGET ${CRYPTO_LIB})
      target_compile_definitions(${CRYPTO_LIB} PRIVATE EC_NO_TABLES)
    endif()
  endforeach()
endif()

message("CRYPTO_HASH: ${CRYPTO_HASH}")
message("CRYPTO_CIPHER: ${CRYPTO_CIPHER}")
message("CRYPTO_UTIL: ${CRYPTO_UTIL}")
message("CRYPTO_PUBLICKEY: ${CRYPTO_PUBLICKEY}")
message("CRYPTO_MATH: ${CRYPTO_MATH}")

foreach(CRYPTO_LIB IN LISTS CRYPTO_HASH CRYPTO_CIPHER CRYPTO_UTIL CRYPTO_PROTOCOL CRYPTO_PUBLICKEY CRYPTO_MATH)
  target_compile_definitions(${CRYPTO_LIB}
    PRIVATE
      SYS_BITS=${SYS_BITS}
  )
  if(HAVE_STDINT_H)
    target_compile_definitions(${CRYPTO_LIB} PRIVATE HAVE_STDINT_H)
  endif()
  if(PYCRYPTO_BIG_ENDIAN)
    target_compile_definitions(${CRYPTO_LIB} PRIVATE PYCRYPTO_BIG_ENDIAN)
  else()
    target_compile_definitions(${CRYPTO_LIB} PRIVATE PYCRYPTO_LITTLE_ENDIAN)
  endif()
  if(HAVE_UINT128)
    target_compile_definitions(${CRYPTO_LIB} PRIVATE HAVE_UINT128)
  endif()
  if(HAVE_CPUID_H)
    target_compile_definitions(${CRYPTO_LIB} PRIVATE HAVE_CPUID_H)
  endif()
  if(HAVE_INTRIN_H)
    target_compile_definitions(${CRYPTO_LIB} PRIVATE HAVE_INTRIN_H)
  endif()
  if(HAVE_POSIX_MEMALIGN)
    target_compile_definitions(${CRYPTO_LIB} PRIVATE HAVE_POSIX_MEMALIGN)
  elseif(HAVE_MEMALIGN)
    target_compile_definitions(${CRYPTO_LIB} PRIVATE HAVE_MEMALIGN)
  endif()
  if(HAVE_SSE2_INTRIN_H)
    target_compile_definitions(${CRYPTO_LIB} PRIVATE HAVE_INTRIN_H USE_SSE2)
    if(CMAKE_SIZEOF_VOID_P EQUAL 4 AND MSVC)
      target_compile_options(${CRYPTO_LIB} PRIVATE /arch:SSE2)
    endif()
  endif()

  if(MSVC)
    target_compile_options(${CRYPTO_LIB}
      PRIVATE
        /sdl-
    )
  endif()

  target_sources(${CRYPTO_LIB}
    PRIVATE
      ${CMAKE_CURRENT_SOURCE_DIR}/src/common.h
      ${CMAKE_CURRENT_SOURCE_DIR}/src/errors.h
  )

  target_link_libraries(${CRYPTO_LIB}
    PRIVATE
      python::python
  )
  if(MSVC)
    target_link_libraries(${CRYPTO_LIB}
      PRIVATE
        $<$<CONFIG:Debug>:vccorlibd.lib>
        $<$<CONFIG:RelWithDebInfo>:vccorlib.lib>
        $<$<CONFIG:Debug>:msvcrtd.lib>
        $<$<CONFIG:RelWithDebInfo>:msvcrt.lib>
    )
  endif()

  target_include_directories(${CRYPTO_LIB}
    PRIVATE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/src>
  )

  set_target_properties(${CRYPTO_LIB}
    PROPERTIES
      PREFIX ""
      SUFFIX ".pyd"
      PDB_OUTPUT_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}
      PDB_NAME ${CRYPTO_LIB}
  )

  if(${CRYPTO_LIB} IN_LIST CRYPTO_HASH)
    set(CRYPTO_INSTALL bin/Python/Lib/site-packages/${NAMESPACE}/Hash/)
  elseif(${CRYPTO_LIB} IN_LIST CRYPTO_CIPHER)
    set(CRYPTO_INSTALL bin/Python/Lib/site-packages/${NAMESPACE}/Cipher/)
  elseif(${CRYPTO_LIB} IN_LIST CRYPTO_UTIL)
    set(CRYPTO_INSTALL bin/Python/Lib/site-packages/${NAMESPACE}/Util/)
  elseif(${CRYPTO_LIB} IN_LIST CRYPTO_PUBLICKEY)
    set(CRYPTO_INSTALL bin/Python/Lib/site-packages/${NAMESPACE}/PublicKey/)
  elseif(${CRYPTO_LIB} IN_LIST CRYPTO_MATH)
    set(CRYPTO_INSTALL bin/Python/Lib/site-packages/${NAMESPACE}/Math/)
  else()
    set(CRYPTO_INSTALL bin/Python/Lib/site-packages/${NAMESPACE}/Protocol/)
  endif()

  if(MSVC)
    target_link_options(${CRYPTO_LIB}
      PRIVATE
        /NODEFAULTLIB:vccorlibd
        /NODEFAULTLIB:msvcrtd
        /NODEFAULTLIB:vccorlib
        /NODEFAULTLIB:msvcrt
        /INCREMENTAL:NO
        /debug
    )
  endif()

  install(TARGETS ${CRYPTO_LIB}
    RUNTIME DESTINATION ${CRYPTO_INSTALL}
  )
  if(MSVC)
    install(FILES
      $<TARGET_PDB_FILE:${CRYPTO_LIB}>
      DESTINATION lib
    )
  endif()
endforeach()

install(DIRECTORY
  ${CMAKE_CURRENT_SOURCE_DIR}/lib/Crypto/
  DESTINATION bin/Python/Lib/site-packages/${NAMESPACE}
  PATTERN SelfTest EXCLUDE
)

if(SEPARATE_NAMESPACE)
  install(CODE "file(GLOB_RECURSE PYMODULES ${CMAKE_INSTALL_PREFIX}/bin/Python/Lib/site-packages/${NAMESPACE}/*.py ${CMAKE_INSTALL_PREFIX}/bin/Python/Lib/site-packages/${NAMESPACE}/*.pyi)")
  install(CODE "foreach(PYMODULE \${PYMODULES})
    file(READ \${PYMODULE} content)
    string(REPLACE \"Crypto.\" \"Cryptodome.\" content \"\${content}\")
    string(REPLACE \"Crypto \" \"Cryptodome \" content \"\${content}\")
    string(REPLACE \"'Crypto'\" \"'Cryptodome'\" content \"\${content}\")
    string(REPLACE \"\\\"Crypto\\\"\" \"\\\"Cryptodome\\\"\" content \"\${content}\")
    file(WRITE \${PYMODULE} \"\${content}\")
  endforeach()")
endif()
