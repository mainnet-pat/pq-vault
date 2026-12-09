/*
 * Freestanding WebAssembly32 API wrapper around Thomas Pornin's audited
 * FIPS 206 FN-DSA-512 C99 implementation (no libc, no WASI, zero syscalls).
 */

#include "sign_inner.h"

#define WASM_EXPORT(name) __attribute__((export_name(name)))

void *memcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    for (size_t i = 0; i < n; i++) d[i] = s[i];
    return dst;
}

void *memmove(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    if (d < s) {
        for (size_t i = 0; i < n; i++) d[i] = s[i];
    } else if (d > s) {
        for (size_t i = n; i > 0; i--) d[i - 1] = s[i - 1];
    }
    return dst;
}

void *memset(void *dst, int c, size_t n) {
    volatile uint8_t *d = (volatile uint8_t *)dst;
    uint8_t v = (uint8_t)c;
    for (size_t i = 0; i < n; i++) d[i] = v;
    return dst;
}

int memcmp(const void *a, const void *b, size_t n) {
    const uint8_t *pa = (const uint8_t *)a;
    const uint8_t *pb = (const uint8_t *)b;
    for (size_t i = 0; i < n; i++) {
        if (pa[i] != pb[i]) return (int)pa[i] - (int)pb[i];
    }
    return 0;
}

size_t strlen(const char *s) {
    size_t n = 0;
    while (s[n] != 0) n++;
    return n;
}

/* Stub sysrng - WASM wrapper strictly uses caller-provided seeded APIs */
int fndsa_sysrng(void *dst, size_t len) {
    (void)dst;
    (void)len;
    return 0;
}

/* Freestanding 128-bit multiplication helper (__multi3) for clang wasm32 -nostdlib */
typedef struct { uint64_t lo; uint64_t hi; } u128_pair;
static uint64_t mul64_hi(uint64_t a, uint64_t b) {
    uint64_t a0 = (uint32_t)a, a1 = a >> 32;
    uint64_t b0 = (uint32_t)b, b1 = b >> 32;
    uint64_t p00 = a0 * b0;
    uint64_t p01 = a0 * b1;
    uint64_t p10 = a1 * b0;
    uint64_t p11 = a1 * b1;
    uint64_t mid = (p00 >> 32) + (uint32_t)p01 + (uint32_t)p10;
    return p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32);
}

unsigned __int128 __multi3(unsigned __int128 a, unsigned __int128 b) {
    uint64_t al = (uint64_t)a, ah = (uint64_t)(a >> 64);
    uint64_t bl = (uint64_t)b, bh = (uint64_t)(b >> 64);
    uint64_t lo = al * bl;
    uint64_t hi = mul64_hi(al, bl) + al * bh + ah * bl;
    return ((unsigned __int128)hi << 64) | lo;
}

/* Static aligned scratch and I/O buffers inside WASM linear memory */
static ALIGN32 uint8_t g_seed[64];
static ALIGN32 uint8_t g_sk[1281];
static ALIGN32 uint8_t g_vk[897];
static ALIGN32 uint8_t g_msg[64];
static ALIGN32 uint8_t g_sig[666];
static ALIGN32 uint8_t g_tmp[32768]; /* >= 59*512 + 31 = 30,239 bytes */

WASM_EXPORT("fndsa512_buf_seed") uint8_t *fndsa512_buf_seed(void) { return g_seed; }
WASM_EXPORT("fndsa512_buf_sk")   uint8_t *fndsa512_buf_sk(void)   { return g_sk; }
WASM_EXPORT("fndsa512_buf_vk")   uint8_t *fndsa512_buf_vk(void)   { return g_vk; }
WASM_EXPORT("fndsa512_buf_msg")  uint8_t *fndsa512_buf_msg(void)  { return g_msg; }
WASM_EXPORT("fndsa512_buf_sig")  uint8_t *fndsa512_buf_sig(void)  { return g_sig; }

WASM_EXPORT("fndsa512_keygen")
int fndsa512_keygen(uint32_t seed_len) {
    if (seed_len == 0 || seed_len > sizeof(g_seed)) return 0;
    return fndsa_keygen_seeded_temp(9, g_seed, seed_len, g_sk, g_vk, g_tmp, sizeof(g_tmp));
}

WASM_EXPORT("fndsa512_sign")
uint32_t fndsa512_sign(uint32_t msg_len, uint32_t seed_len) {
    if (msg_len == 0 || msg_len > sizeof(g_msg)) return 0;
    if (seed_len == 0 || seed_len > sizeof(g_seed)) return 0;
    return (uint32_t)fndsa_sign_seeded_temp(
        g_sk, sizeof(g_sk),
        NULL, 0,
        FNDSA_HASH_ID_RAW,
        g_msg, msg_len,
        g_seed, seed_len,
        g_sig, sizeof(g_sig),
        g_tmp, sizeof(g_tmp)
    );
}

WASM_EXPORT("fndsa512_verify")
int fndsa512_verify(uint32_t msg_len) {
    if (msg_len == 0 || msg_len > sizeof(g_msg)) return 0;
    return fndsa_verify_temp(
        g_sig, sizeof(g_sig),
        g_vk, sizeof(g_vk),
        NULL, 0,
        FNDSA_HASH_ID_RAW,
        g_msg, msg_len,
        g_tmp, sizeof(g_tmp)
    );
}

/* Validate 1,281-byte FN-DSA-512 signing key and derive its 897-byte verifying key. */
WASM_EXPORT("fndsa512_derive_vk")
int fndsa512_derive_vk(void) {
    if (g_sk[0] != 0x59) return 0;
    const unsigned logn = 9;
    const size_t n = 512;
    int8_t *f = (int8_t *)(g_tmp + 4 * n);
    int8_t *g = f + n;
    size_t k, j = 1;
    k = trim_i8_decode(logn, g_sk + j, f, 6);
    if (k == 0) return 0;
    j += k;
    k = trim_i8_decode(logn, g_sk + j, g, 6);
    if (k == 0) return 0;

    uint16_t *t1 = (uint16_t *)g_tmp;
    uint16_t *t0 = t1 + n;
    mqpoly_small_to_int(logn, g, t0);
    mqpoly_small_to_int(logn, f, t1);
    mqpoly_int_to_ntt(logn, t0);
    mqpoly_int_to_ntt(logn, t1);
    if (!mqpoly_div_ntt(logn, t0, t1)) return 0;
    mqpoly_ntt_to_int(logn, t0);
    mqpoly_int_to_ext(logn, t0);
    g_vk[0] = 0x09;
    mqpoly_encode(logn, t0, g_vk + 1);
    return 1;
}

WASM_EXPORT("fndsa512_zeroize")
void fndsa512_zeroize(void) {
    memset(g_seed, 0, sizeof(g_seed));
    memset(g_sk, 0, sizeof(g_sk));
    memset(g_vk, 0, sizeof(g_vk));
    memset(g_msg, 0, sizeof(g_msg));
    memset(g_sig, 0, sizeof(g_sig));
    memset(g_tmp, 0, sizeof(g_tmp));
}
