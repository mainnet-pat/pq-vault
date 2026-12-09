# Copyright (c) 2026 The Bitcoin developers

project(fndsa LANGUAGES C)

# Vendored c-fn-dsa (FN-DSA / Falcon) library; see BCHN-VENDORING.md.
# The library is self-configuring: SSE2/NEON are detected at compile time
# and AVX2 use is gated at runtime, so no special flags are required.
add_library(fndsa
	codec.c
	kgen.c
	kgen_fxp.c
	kgen_gauss.c
	kgen_mp31.c
	kgen_ntru.c
	kgen_poly.c
	kgen_zint31.c
	mq.c
	sha3.c
	sign.c
	sign_core.c
	sign_fpoly.c
	sign_fpr.c
	sign_sampler.c
	sysrng.c
	util.c
	vrfy.c
)

# NOTE: no exported include directory on purpose. Consumers include the
# public header as <fndsa/fndsa.h> (relative to src/), which avoids an
# include-path collision with the src/fndsa.h C++ wrapper.

# The NEON code paths use __attribute__((target("neon"))), which gcc does not
# accept on aarch64 (where NEON is unconditionally available anyway). Use the
# portable plain-C code paths instead; only signing speed is affected.
if(CMAKE_C_COMPILER_ID STREQUAL "GNU" AND CMAKE_SYSTEM_PROCESSOR MATCHES "aarch64|arm64")
	target_compile_definitions(fndsa PRIVATE FNDSA_NEON=0)
endif()

# Small CLI exposing FN-DSA-512 keygen/sign/verify, used by the Python
# functional test framework (which has no native FN-DSA implementation).
add_executable(fndsa-tool fndsa-tool.c)
target_link_libraries(fndsa-tool fndsa)
