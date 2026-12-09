/*
 * fndsa-tool: minimal CLI exposing FN-DSA-512 (Falcon-512) keygen/sign/verify
 * from the vendored c-fn-dsa library, primarily for use by the Python
 * functional test framework (which has no native FN-DSA implementation).
 *
 * NOTE: this file is a BCHN addition, not part of upstream c-fn-dsa.
 *
 * Usage:
 *   fndsa-tool keygen <seed_hex>
 *       Deterministically derive a key pair from the seed.
 *       Prints two lines: "seckey <hex>" (1281 B) and "pubkey <hex>" (897 B).
 *   fndsa-tool sign <seckey_hex> <digest32_hex> [<seed_hex>]
 *       Sign a 32-byte digest (raw message, empty context -- the same
 *       parameters consensus verification uses). If seed_hex is given the
 *       signature is deterministic, otherwise the OS RNG is used.
 *       Prints one line: "sig <hex>" (666 B).
 *   fndsa-tool verify <pubkey_hex> <digest32_hex> <sig_hex>
 *       Prints "OK" and exits 0 if valid, prints "FAIL" and exits 1 if not.
 */
#include "fndsa.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LOGN 9
#define SK_SIZE FNDSA_SIGN_KEY_SIZE(LOGN)   /* 1281 */
#define PK_SIZE FNDSA_VRFY_KEY_SIZE(LOGN)   /*  897 */
#define SIG_SIZE FNDSA_SIGNATURE_SIZE(LOGN) /*  666 */

static int hexval(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Decodes hex into a malloc'd buffer; returns NULL on bad input. */
static unsigned char *unhex(const char *s, size_t *len_out) {
    size_t slen = strlen(s);
    if (slen % 2 != 0) return NULL;
    size_t len = slen / 2;
    unsigned char *buf = malloc(len ? len : 1);
    if (buf == NULL) return NULL;
    for (size_t i = 0; i < len; i++) {
        int hi = hexval(s[2 * i]), lo = hexval(s[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            free(buf);
            return NULL;
        }
        buf[i] = (unsigned char)((hi << 4) | lo);
    }
    *len_out = len;
    return buf;
}

static void print_hex(const char *label, const unsigned char *buf, size_t len) {
    printf("%s ", label);
    for (size_t i = 0; i < len; i++) {
        printf("%02x", buf[i]);
    }
    printf("\n");
}

static int usage(void) {
    fprintf(stderr,
            "usage: fndsa-tool keygen <seed_hex>\n"
            "       fndsa-tool sign <seckey_hex> <digest32_hex> [<seed_hex>]\n"
            "       fndsa-tool verify <pubkey_hex> <digest32_hex> <sig_hex>\n");
    return 2;
}

int main(int argc, char **argv) {
    if (argc < 2) return usage();

    if (strcmp(argv[1], "keygen") == 0) {
        if (argc != 3) return usage();
        size_t seed_len;
        unsigned char *seed = unhex(argv[2], &seed_len);
        if (seed == NULL || seed_len == 0) {
            fprintf(stderr, "error: bad seed hex\n");
            return 2;
        }
        unsigned char sk[SK_SIZE], pk[PK_SIZE];
        fndsa_keygen_seeded(LOGN, seed, seed_len, sk, pk);
        print_hex("seckey", sk, sizeof sk);
        print_hex("pubkey", pk, sizeof pk);
        free(seed);
        return 0;
    }

    if (strcmp(argv[1], "sign") == 0) {
        if (argc != 4 && argc != 5) return usage();
        size_t sk_len, hv_len;
        unsigned char *sk = unhex(argv[2], &sk_len);
        unsigned char *hv = unhex(argv[3], &hv_len);
        if (sk == NULL || sk_len != SK_SIZE || hv == NULL || hv_len != 32) {
            fprintf(stderr, "error: expected %u-byte seckey hex and 32-byte digest hex\n",
                    (unsigned)SK_SIZE);
            return 2;
        }
        unsigned char sig[SIG_SIZE];
        size_t r;
        if (argc == 5) {
            size_t seed_len;
            unsigned char *seed = unhex(argv[4], &seed_len);
            if (seed == NULL || seed_len == 0) {
                fprintf(stderr, "error: bad seed hex\n");
                return 2;
            }
            r = fndsa_sign_seeded(sk, sk_len, NULL, 0, FNDSA_HASH_ID_RAW, hv, hv_len,
                                  seed, seed_len, sig, sizeof sig);
            free(seed);
        } else {
            r = fndsa_sign(sk, sk_len, NULL, 0, FNDSA_HASH_ID_RAW, hv, hv_len,
                           sig, sizeof sig);
        }
        free(sk);
        free(hv);
        if (r != SIG_SIZE) {
            fprintf(stderr, "error: signing failed\n");
            return 1;
        }
        print_hex("sig", sig, sizeof sig);
        return 0;
    }

    if (strcmp(argv[1], "verify") == 0) {
        if (argc != 5) return usage();
        size_t pk_len, hv_len, sig_len;
        unsigned char *pk = unhex(argv[2], &pk_len);
        unsigned char *hv = unhex(argv[3], &hv_len);
        unsigned char *sig = unhex(argv[4], &sig_len);
        if (pk == NULL || pk_len != PK_SIZE || hv == NULL || hv_len != 32 ||
            sig == NULL || sig_len != SIG_SIZE) {
            fprintf(stderr, "error: expected %u-byte pubkey, 32-byte digest, %u-byte sig\n",
                    (unsigned)PK_SIZE, (unsigned)SIG_SIZE);
            return 2;
        }
        int ok = fndsa_verify(sig, sig_len, pk, pk_len, NULL, 0, FNDSA_HASH_ID_RAW, hv, hv_len);
        free(pk);
        free(hv);
        free(sig);
        printf("%s\n", ok == 1 ? "OK" : "FAIL");
        return ok == 1 ? 0 : 1;
    }

    return usage();
}
