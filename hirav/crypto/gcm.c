/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 *
 * hirav/crypto/gcm.c -- Hira-V's in place of Dropbear's src/gcm.c:
 * aes128-gcm@openssh.com and aes256-gcm@openssh.com (RFC 5647 as OpenSSH does it)
 * with tls.lib's AEAD, one call a packet. The packet's length (4 bytes) is the
 * additional data; the nonce a 4-byte fixed part and an 8-byte counter, moved on
 * after each packet. The same mode table as Dropbear's (algo.h).
 */
#include "includes.h"
#include "algo.h"
#include "dbutil.h"
#include "gcm.h"
#include "hv_crypto.h"

#if DROPBEAR_ENABLE_GCM_MODE

#define GHASH_LEN 16

static const struct dropbear_hash dropbear_ghash = {NULL, 0, GHASH_LEN};   /* the tag: packet.c's MAC size */

static int dropbear_gcm_start(int UNUSED(cipher), const unsigned char *IV, const unsigned char *key, int keylen,
		int UNUSED(num_rounds), dropbear_gcm_state *state) {
	state->gcm.obj = hv_aead_new(keylen == 16 ? HV_AEAD_AES128_GCM : HV_AEAD_AES256_GCM, key, keylen);
	if (state->gcm.obj == NULL || (keylen != 16 && keylen != 32)) {
		return CRYPT_ERROR;
	}
	memcpy(state->iv, IV, GCM_NONCE_LEN);
	return CRYPT_OK;
}

/* in: length (4) || text (len - 4) [|| tag (16), decrypting]; out: the same, the text transformed */
static int dropbear_gcm_crypt(unsigned int UNUSED(seq), const unsigned char *in, unsigned char *out,
		unsigned long len, unsigned long taglen, dropbear_gcm_state *state, int direction) {
	unsigned char *iv;
	int i, r;

	if (len < 4 || taglen != GHASH_LEN) {
		return CRYPT_ERROR;
	}
	if (out != in) {
		memmove(out, in, 4);
	}
	if (direction == LTC_ENCRYPT) {
		r = hv_aead_seal(state->gcm.obj, state->iv, in, 4, in + 4, len - 4, out + 4);
	} else {
		r = hv_aead_open(state->gcm.obj, state->iv, in, 4, in + 4, len - 4 + GHASH_LEN, out + 4);
	}
	if (r != 0) {
		return CRYPT_ERROR;
	}
	iv = state->iv + GCM_IVFIX_LEN;                 /* the invocation counter */
	for (i = GCM_IVCTR_LEN - 1; i >= 0 && ++iv[i] == 0; i--);
	return CRYPT_OK;
}

static int dropbear_gcm_getlength(unsigned int UNUSED(seq), const unsigned char *in, unsigned int *outlen,
		unsigned long len, dropbear_gcm_state* UNUSED(state)) {
	if (len < 4) {
		return CRYPT_ERROR;
	}
	LOAD32H(*outlen, in);
	return CRYPT_OK;
}

const struct dropbear_cipher_mode dropbear_mode_gcm =
	{(void *)dropbear_gcm_start, NULL, NULL,
	 (void *)dropbear_gcm_crypt,
	 (void *)dropbear_gcm_getlength, &dropbear_ghash};

#endif /* DROPBEAR_ENABLE_GCM_MODE */
