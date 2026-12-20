/* Course experiment driver; the crypto implementation is upstream code. */
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "params.h"
#include "sign.h"
#include "stats.h"

struct lab_counts lab_stats;
int pristine_signature_internal(uint8_t *, size_t *, const uint8_t *, size_t,
                                const uint8_t *, size_t, const uint8_t *, const uint8_t *);

static const uint8_t context[] = "CS666";
static const char *cases[] = {
    "original", "modified_message", "modified_signature", "wrong_public_key"
};
static void require(int condition, const char *why) {
    if (!condition) { fprintf(stderr, "ERROR: %s\n", why); exit(1); }
}
static FILE *out(const char *path) {
    FILE *f = fopen(path, "w");
    if (f == NULL) { perror(path); exit(1); }
    return f;
}
static void verify_counters(void) {
    require(lab_stats.attempts == 1 + lab_stats.reject_z +
        lab_stats.reject_lowbits + lab_stats.reject_ct0 + lab_stats.reject_hint,
        "each successful signer call must have exactly one accepted attempt");
}
static size_t message(uint8_t *m, size_t bytes, const char *kind, int key, int trial) {
    int n = snprintf((char *)m, bytes, "CS666/%s/key/%d/trial/%d", kind, key, trial);
    require(n > 0 && (size_t)n < bytes, "message length");
    return (size_t)n;
}

int main(int argc, char **argv) {
    require(argc == 6, "usage: experiment KEYS SIGNATURES_PER_KEY FUNCTIONAL_PER_KEY functional.csv attempts.csv");
    int keys = atoi(argv[1]), trials = atoi(argv[2]), functional = atoi(argv[3]);
    require(keys > 0 && trials > 0 && functional > 0, "trial sizes must be positive");
    FILE *f = out(argv[4]), *a = out(argv[5]);
    fprintf(f, "key_id,trial,test,expected,observed,pass\n");
    fprintf(a, "key_id,trial,attempts,reject_z,reject_lowbits,reject_ct0,reject_hint,verified\n");
    int equivalence = 0;
    printf("Reference mode %d; N=%d q=%d K=%d L=%d ETA=%d TAU=%d BETA=%d GAMMA1=%d GAMMA2=%d OMEGA=%d D=%d\n",
          DILITHIUM_MODE, N, Q, K, L, ETA, TAU, BETA, GAMMA1, GAMMA2, OMEGA, D);
    printf("Public key: %d bytes; secret key: %d bytes; signature: %d bytes\n",
          CRYPTO_PUBLICKEYBYTES, CRYPTO_SECRETKEYBYTES, CRYPTO_BYTES);
    for (int k = 1; k <= keys; ++k) {
        uint8_t pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES];
        uint8_t wrong_pk[CRYPTO_PUBLICKEYBYTES], wrong_sk[CRYPTO_SECRETKEYBYTES];
        require(crypto_sign_keypair(pk, sk) == 0, "keygen");
        require(crypto_sign_keypair(wrong_pk, wrong_sk) == 0, "second keygen");
        require(memcmp(pk, wrong_pk, sizeof pk) != 0, "independent key pair");
        /* Validation, not a separate experiment: compare bytes for the same
         * key, message, context prefix and explicit random seed. Fixed seed is
         * only used here with disposable keys. */
        for (int i = 0; i < 2; ++i) {
            uint8_t m[100], s1[CRYPTO_BYTES], s2[CRYPTO_BYTES], rnd[RNDBYTES];
            uint8_t pre[2 + sizeof context - 1] = {0, sizeof context - 1};
            memcpy(pre + 2, context, sizeof context - 1);
            size_t len = message(m, sizeof m, "equivalence", k, i), l1 = 0, l2 = 0;
            memset(rnd, i + 1, sizeof rnd);
            require(pristine_signature_internal(s1, &l1, m, len, pre, sizeof pre, rnd, sk) == 0,
                    "pristine signing");
            require(crypto_sign_signature_internal(s2, &l2, m, len, pre, sizeof pre, rnd, sk) == 0,
                    "instrumented signing");
            require(l1 == CRYPTO_BYTES && l1 == l2 && memcmp(s1, s2, l1) == 0,
                    "instrumentation changed signature");
            verify_counters();
            ++equivalence;
        }
        /* Experiment 1: independent functional tests. */
        for (int i = 1; i <= functional; ++i) {
            uint8_t m[100], altered[100], sig[CRYPTO_BYTES], bad[CRYPTO_BYTES];
            size_t len = message(m, sizeof m, "functional", k, i), slen = 0;
            require(crypto_sign_signature(sig, &slen, m, len, context, sizeof context - 1, sk) == 0,
                    "functional sign");
            require(slen == CRYPTO_BYTES, "signature length");
            memcpy(altered, m, len); altered[0] ^= 1;
            memcpy(bad, sig, slen); bad[0] ^= 1;
            int accepted[] = {
                crypto_sign_verify(sig, slen, m, len, context, sizeof context - 1, pk) == 0,
                crypto_sign_verify(sig, slen, altered, len, context, sizeof context - 1, pk) == 0,
                crypto_sign_verify(bad, slen, m, len, context, sizeof context - 1, pk) == 0,
                crypto_sign_verify(sig, slen, m, len, context, sizeof context - 1, wrong_pk) == 0
            };
            for (int j = 0; j < 4; ++j) {
                int expected = j == 0;
                fprintf(f, "%d,%d,%s,%s,%s,%d\n", k, i, cases[j],
                        expected ? "accept" : "reject", accepted[j] ? "accept" : "reject",
                        accepted[j] == expected);
                require(accepted[j] == expected, cases[j]);
            }
        }
        /* Experiment 2: collect one aggregate row per completed signature.
         * No keys, masks, coefficients, or challenge values are logged. */
        for (int i = 1; i <= trials; ++i) {
            uint8_t m[100], sig[CRYPTO_BYTES];
            size_t len = message(m, sizeof m, "rejection", k, i), slen = 0;
            require(crypto_sign_signature(sig, &slen, m, len, context, sizeof context - 1, sk) == 0,
                    "rejection experiment sign");
            verify_counters();
            int verified = slen == CRYPTO_BYTES &&
                crypto_sign_verify(sig, slen, m, len, context, sizeof context - 1, pk) == 0;
            fprintf(a, "%d,%d,%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%d\n",
                    k, i, lab_stats.attempts, lab_stats.reject_z, lab_stats.reject_lowbits,
                    lab_stats.reject_ct0, lab_stats.reject_hint, verified);
            require(verified, "valid signature failed to verify");
        }
        printf("Completed key %d/%d\n", k, keys); fflush(stdout);
    }
    require(fclose(f) == 0 && fclose(a) == 0, "close output");
    printf("Pristine/instrumented signature bytes matched in %d/%d validation cases.\n",
           equivalence, keys * 2);
    return 0;
}
