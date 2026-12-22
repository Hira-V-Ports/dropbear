/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 *
 * hirav/crypto/tomcrypt.h -- the part of LibTomCrypt's interface Dropbear's own
 * files call, for Hira-V (not LibTomCrypt). Nothing here computes: every call
 * goes to ltc_shim.cpp, which hands it to tls.lib's crypto (Mbed TLS behind it:
 * software/lib/tls/crypto.hpp) or to Monocypher (ChaCha20 with a 64-bit nonce and
 * Poly1305, for chacha20-poly1305@openssh.com). Dropbear's bundled libtomcrypt/
 * and libtommath/ are not built.
 *
 * The states are plain structs, as LibTomCrypt's are, because Dropbear copies
 * them with memcpy (the exchange hash, taken part way and continued: common-kex.c
 * hashkeys). A hash or HMAC state holds a tls.lib Digest and the address it was
 * made at; a state found at another address is a copy, and clones the Digest
 * before its first use (ltc_shim.cpp, hv_state_own).
 */
#ifndef HIRAV_TOMCRYPT_H
#define HIRAV_TOMCRYPT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
	CRYPT_OK = 0, CRYPT_ERROR, CRYPT_NOP, CRYPT_INVALID_KEYSIZE, CRYPT_INVALID_ROUNDS,
	CRYPT_FAIL_TESTVECTOR, CRYPT_BUFFER_OVERFLOW, CRYPT_INVALID_PACKET, CRYPT_INVALID_PRNGSIZE,
	CRYPT_ERROR_READPRNG, CRYPT_INVALID_CIPHER, CRYPT_INVALID_HASH, CRYPT_INVALID_PRNG, CRYPT_MEM,
	CRYPT_PK_TYPE_MISMATCH, CRYPT_PK_NOT_PRIVATE, CRYPT_INVALID_ARG, CRYPT_FILE_NOTFOUND,
	CRYPT_PK_INVALID_TYPE, CRYPT_OVERFLOW, CRYPT_PK_ASN1_ERROR, CRYPT_INPUT_TOO_LONG,
	CRYPT_PK_INVALID_SIZE, CRYPT_INVALID_PRIME_SIZE, CRYPT_PK_INVALID_PADDING, CRYPT_HASH_OVERFLOW
};

#define LTC_ENCRYPT 0
#define LTC_DECRYPT 1
#define CTR_COUNTER_LITTLE_ENDIAN 0x0000
#define CTR_COUNTER_BIG_ENDIAN    0x1000
#define MAXBLOCKSIZE 144
#define PK_PUBLIC  0
#define PK_PRIVATE 1

/* LibTomCrypt's byte-order macros (big-endian, "H") */
#define STORE32H(x, y) do { (y)[0] = (unsigned char)(((x) >> 24) & 255); (y)[1] = (unsigned char)(((x) >> 16) & 255); \
	(y)[2] = (unsigned char)(((x) >> 8) & 255); (y)[3] = (unsigned char)((x) & 255); } while (0)
#define LOAD32H(x, y) do { (x) = ((uint32_t)((y)[0] & 255) << 24) | ((uint32_t)((y)[1] & 255) << 16) | \
	((uint32_t)((y)[2] & 255) << 8) | ((uint32_t)((y)[3] & 255)); } while (0)
#define STORE64H(x, y) do { STORE32H((uint32_t)((uint64_t)(x) >> 32), (y)); STORE32H((uint32_t)(x), (y) + 4); } while (0)
#define LOAD64H(x, y) do { uint32_t hv_hi_, hv_lo_; LOAD32H(hv_hi_, (y)); LOAD32H(hv_lo_, (y) + 4); \
	(x) = ((uint64_t)hv_hi_ << 32) | hv_lo_; } while (0)

#define STORE32L(x, y) do { (y)[3] = (unsigned char)(((x) >> 24) & 255); (y)[2] = (unsigned char)(((x) >> 16) & 255); \
	(y)[1] = (unsigned char)(((x) >> 8) & 255); (y)[0] = (unsigned char)((x) & 255); } while (0)
#define STORE64L(x, y) do { STORE32L((uint32_t)(x), (y)); STORE32L((uint32_t)((uint64_t)(x) >> 32), (y) + 4); } while (0)

/* ---- hashes ------------------------------------------------------------ */

typedef struct {
	void *self;     /* where it was made: elsewhere, it is a copy (clone before use) */
	void *obj;      /* tls::crypto::Digest* */
	int   hash;     /* tls::crypto::Hash */
	int   pad;
} hash_state;

struct ltc_hash_descriptor {
	const char *name;
	unsigned char ID;
	unsigned long hashsize;
	unsigned long blocksize;
	int (*init)(hash_state *hs);
	int (*process)(hash_state *hs, const unsigned char *in, unsigned long inlen);
	int (*done)(hash_state *hs, unsigned char *out);
};

extern const struct ltc_hash_descriptor sha1_desc, sha256_desc, sha384_desc, sha512_desc;

int sha1_init(hash_state *hs);
int sha1_process(hash_state *hs, const unsigned char *in, unsigned long inlen);
int sha1_done(hash_state *hs, unsigned char *out);
int sha256_init(hash_state *hs);
int sha256_process(hash_state *hs, const unsigned char *in, unsigned long inlen);
int sha256_done(hash_state *hs, unsigned char *out);
int sha384_init(hash_state *hs);
int sha384_process(hash_state *hs, const unsigned char *in, unsigned long inlen);
int sha384_done(hash_state *hs, unsigned char *out);
int sha512_init(hash_state *hs);
int sha512_process(hash_state *hs, const unsigned char *in, unsigned long inlen);
int sha512_done(hash_state *hs, unsigned char *out);

int register_hash(const struct ltc_hash_descriptor *h);
int find_hash(const char *name);
int hash_memory(int hash, const unsigned char *in, unsigned long inlen, unsigned char *out,
		unsigned long *outlen);

/* ---- ciphers: AES only, by name, for CTR mode (aes*-ctr) and GCM -------- */

struct ltc_cipher_descriptor {
	const char *name;
	unsigned char ID;
	int min_key_length, max_key_length, block_length, default_rounds;
};

extern const struct ltc_cipher_descriptor aes_desc;

int register_cipher(const struct ltc_cipher_descriptor *c);
int find_cipher(const char *name);

typedef struct {
	void *obj;      /* tls::crypto::Stream* */
} symmetric_CTR;

int ctr_start(int cipher, const unsigned char *IV, const unsigned char *key, int keylen, int num_rounds,
		int ctr_mode, symmetric_CTR *ctr);
int ctr_encrypt(const unsigned char *pt, unsigned char *ct, unsigned long len, symmetric_CTR *ctr);
int ctr_decrypt(const unsigned char *ct, unsigned char *pt, unsigned long len, symmetric_CTR *ctr);
int ctr_done(symmetric_CTR *ctr);

/* AES-GCM (aes*-gcm@openssh.com): Dropbear's gcm.c is replaced by hirav/crypto/gcm.c, which uses
   tls.lib's AEAD whole-packet; this state is what it keeps. */
typedef struct {
	void *obj;      /* tls::crypto::Aead* */
} gcm_state;

/* ---- MACs --------------------------------------------------------------- */

typedef struct {
	void *self;
	void *obj;      /* tls::crypto::Digest* (an HMAC) */
	int   hash;
	int   pad;
} hmac_state;

int hmac_init(hmac_state *hmac, int hash, const unsigned char *key, unsigned long keylen);
int hmac_process(hmac_state *hmac, const unsigned char *in, unsigned long inlen);
int hmac_done(hmac_state *hmac, unsigned char *out, unsigned long *outlen);

/* ---- ChaCha20 (64-bit nonce, DJB's) and Poly1305: Monocypher ------------- */

typedef struct {
	unsigned char key[32];
	unsigned char nonce[8];
	uint64_t ctr;
} chacha_state;

int chacha_setup(chacha_state *st, const unsigned char *key, unsigned long keylen, int rounds);
int chacha_ivctr64(chacha_state *st, const unsigned char *iv, unsigned long ivlen, uint64_t counter);
int chacha_crypt(chacha_state *st, const unsigned char *in, unsigned long inlen, unsigned char *out);
int chacha_keystream(chacha_state *st, unsigned char *out, unsigned long outlen);
int chacha_done(chacha_state *st);

typedef struct {
	_Alignas(8) unsigned char ctx[96];   /* Monocypher's crypto_poly1305_ctx (80 bytes on RV32 and RV64) */
} poly1305_state;

int poly1305_init(poly1305_state *st, const unsigned char *key, unsigned long keylen);
int poly1305_process(poly1305_state *st, const unsigned char *in, unsigned long inlen);
int poly1305_done(poly1305_state *st, unsigned char *mac, unsigned long *maclen);

/* ---- elliptic curves: the key objects of hirav/crypto/ecc.c ------------- */

typedef struct {
	int size;                     /* the field's bytes: 32 for P-256 */
	const char *name;             /* "ECC-256" */
	int curve;                    /* tls::crypto::Curve */
	int keytype;                  /* tls::crypto::KeyType */
} ltc_ecc_set_type;

struct mp_int_s;
typedef struct {
	int type;                     /* PK_PRIVATE or PK_PUBLIC */
	int idx;
	const ltc_ecc_set_type *dp;
	void *pub;                    /* tls::crypto::PublicKey*: verifies */
	void *priv;                   /* tls::crypto::PrivateKey*: signs (a host or user key) */
	void *ka;                     /* tls::crypto::KeyAgreement*: an ephemeral ECDH key */
	struct mp_int_s *k;           /* unused (keyimport.c's, not built) */
	unsigned char point[97];      /* the public point, uncompressed (04 || X || Y) */
	unsigned int point_len;
} ecc_key;

/* an ephemeral key for ECDH (kex-ecdh.c): the prng arguments are ignored (the kernel's generator) */
int ecc_make_key_ex(void *prng, int wprng, ecc_key *key, const ltc_ecc_set_type *dp);
void ecc_free(ecc_key *key);

/* ---- base64 (authorized_keys, known_hosts) ------------------------------- */

int base64_encode(const unsigned char *in, unsigned long len, unsigned char *out, unsigned long *outlen);
int base64_decode(const unsigned char *in, unsigned long len, unsigned char *out, unsigned long *outlen);

/* ---- the rest ------------------------------------------------------------ */

void zeromem(volatile void *dst, size_t len);
void burn_stack(unsigned long len);
int  crypt_get_constant(const char *name, int *value);

/* Hira-V: the random bytes and keys under Dropbear's own files (ltc_shim.cpp) */
int  hv_random(void *out, unsigned long n);                       /* 0, or -1 (no entropy: the caller ends) */
void hv_crypto_fatal(const char *what);

#ifdef __cplusplus
}
#endif

#endif /* HIRAV_TOMCRYPT_H */
