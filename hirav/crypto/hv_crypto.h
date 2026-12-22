/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 *
 * hirav/crypto/hv_crypto.h -- the keys, signatures and AEADs Hira-V's
 * replacements of Dropbear's algorithm files (rsa.c, ecc.c, ecdsa.c, gcm.c,
 * curve25519.c) use: a C face on tls.lib's crypto (software/lib/tls/crypto.hpp)
 * and Monocypher, implemented in ltc_shim.cpp. Keys are opaque handles, each
 * the caller's to free.
 */
#ifndef HIRAV_HV_CRYPTO_H
#define HIRAV_HV_CRYPTO_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* tls::crypto's numbers */
enum { HV_KEY_RSA = 1, HV_KEY_P256 = 2, HV_KEY_P384 = 3 };
enum { HV_CURVE_X25519 = 1, HV_CURVE_P256 = 2, HV_CURVE_P384 = 3 };
enum {
	HV_SIG_RSA_SHA1 = 1, HV_SIG_RSA_SHA256 = 2, HV_SIG_RSA_SHA384 = 3, HV_SIG_RSA_SHA512 = 4,
	HV_SIG_ECDSA_SHA256 = 8, HV_SIG_ECDSA_SHA384 = 9, HV_SIG_ECDSA_SHA512 = 10
};
enum { HV_AEAD_AES128_GCM = 1, HV_AEAD_AES256_GCM = 2 };

typedef struct hv_public hv_public;     /* a public key: verifies */
typedef struct hv_private hv_private;   /* a private key: signs */

/* Public keys from SSH's parts: RSA's n and e (big-endian magnitudes), an EC key's uncompressed point.
   Null if refused (a point not on the curve, a malformed key). */
hv_public *hv_rsa_public(const uint8_t *n, unsigned nlen, const uint8_t *e, unsigned elen);
hv_public *hv_ec_public(int keytype, const uint8_t *point, unsigned len);
/* 0 if sig is msg's signature by the key under the scheme (hashed inside); -1 otherwise */
int  hv_verify(const hv_public *k, int scheme, const void *msg, unsigned n, const uint8_t *sig, unsigned siglen);
void hv_public_free(hv_public *k);

/* Private keys from SSH's parts. RSA: n, e, d, p, q (Dropbear's key file; the CRT values are worked out here).
   EC: the scalar d and the public point. Null if refused. */
hv_private *hv_rsa_private(const uint8_t *n, unsigned nlen, const uint8_t *e, unsigned elen,
		const uint8_t *d, unsigned dlen, const uint8_t *p, unsigned plen, const uint8_t *q, unsigned qlen);
hv_private *hv_ec_private(int keytype, const uint8_t *d, unsigned dlen, const uint8_t *point, unsigned plen);
/* A new key pair from the kernel's generator. RSA: bits 2048..4096. */
hv_private *hv_generate(int keytype, unsigned bits);
/* A key's parts, big-endian, no leading zeros: RSA 0 n, 1 e, 2 d, 3 p, 4 q; EC 0 d, 1 the point.
   The length, or 0 (no such part, or cap too small). */
unsigned hv_private_part(const hv_private *k, int which, uint8_t *out, unsigned cap);
/* The signature's length (RSA: the modulus's bytes; ECDSA: r || s, each the curve's size), or 0 */
unsigned hv_sign(hv_private *k, int scheme, const void *msg, unsigned n, uint8_t *sig, unsigned cap);
void hv_private_free(hv_private *k);

/* An AEAD with its key (12-byte nonce, 16-byte tag after the text): seal writes n + 16 bytes, open takes
   n bytes (text + tag) and writes n - 16. 0 or -1 (open: the tag did not match). */
void *hv_aead_new(int kind, const uint8_t *key, unsigned keylen);
int   hv_aead_seal(void *a, const uint8_t nonce[12], const void *ad, unsigned adn, const void *in, unsigned n, uint8_t *out);
int   hv_aead_open(void *a, const uint8_t nonce[12], const void *ad, unsigned adn, const void *in, unsigned n, uint8_t *out);
void  hv_aead_free(void *a);

/* ECDH: the shared secret's length (the X coordinate) or 0 (a bad point) */
unsigned hv_ecdh_agree(void *ka, const uint8_t *peer, unsigned peerlen, uint8_t *out, unsigned cap);

/* X25519 and Ed25519 (Monocypher) */
void hv_x25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t point[32]);
void hv_ed25519_public(uint8_t pk[32], const uint8_t seed[32]);
void hv_ed25519_sign(uint8_t sig[64], const uint8_t seed[32], const uint8_t pk[32], const void *msg, unsigned n);
int  hv_ed25519_check(const uint8_t sig[64], const uint8_t pk[32], const void *msg, unsigned n);   /* 0: good */

#ifdef __cplusplus
}
#endif

#endif /* HIRAV_HV_CRYPTO_H */
