/* Compile the unmodified upstream signer under separate symbol names.
 * This allows a byte-for-byte check with the instrumented signer. */
#include "sign.h"
#undef crypto_sign_keypair
#undef crypto_sign_signature_internal
#undef crypto_sign_signature
#undef crypto_sign
#undef crypto_sign_verify_internal
#undef crypto_sign_verify
#undef crypto_sign_open
#define crypto_sign_keypair pristine_keypair
#define crypto_sign_signature_internal pristine_signature_internal
#define crypto_sign_signature pristine_signature
#define crypto_sign pristine_sign
#define crypto_sign_verify_internal pristine_verify_internal
#define crypto_sign_verify pristine_verify
#define crypto_sign_open pristine_open
#include "../vendor/ref/sign.c"
