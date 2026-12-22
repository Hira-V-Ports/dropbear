/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 *
 * hirav/crypto/ecc.c -- Hira-V's in place of Dropbear's src/ecc.c: the curves
 * (P-256; P-384 when DROPBEAR_ECC_384), and points read and written in SSH's raw
 * form, as ecc_key objects whose arithmetic is tls.lib's (tomcrypt.h, hv_keys.cpp).
 * kex-ecdh.c is Dropbear's own, unchanged, over these.
 */
#include "includes.h"
#include "dbutil.h"
#include "bignum.h"
#include "ecc.h"
#include "hv_crypto.h"

#if DROPBEAR_ECC

#if DROPBEAR_ECC_256
static const ltc_ecc_set_type dp_p256 = { 32, "ECC-256", HV_CURVE_P256, HV_KEY_P256 };
struct dropbear_ecc_curve ecc_curve_nistp256 = { 32, &dp_p256, &sha256_desc, "nistp256" };
#endif
#if DROPBEAR_ECC_384
static const ltc_ecc_set_type dp_p384 = { 48, "ECC-384", HV_CURVE_P384, HV_KEY_P384 };
struct dropbear_ecc_curve ecc_curve_nistp384 = { 48, &dp_p384, &sha384_desc, "nistp384" };
#endif
#if DROPBEAR_ECC_521
#error "tls.lib has no P-521: leave DROPBEAR_ECC_521 off"
#endif

struct dropbear_ecc_curve *dropbear_ecc_curves[] = {
#if DROPBEAR_ECC_256
	&ecc_curve_nistp256,
#endif
#if DROPBEAR_ECC_384
	&ecc_curve_nistp384,
#endif
	NULL
};

void dropbear_ecc_fill_dp(void) {
	/* the domain parameters are set above */
}

struct dropbear_ecc_curve* curve_for_dp(const ltc_ecc_set_type *dp) {
	struct dropbear_ecc_curve **curve = NULL;
	for (curve = dropbear_ecc_curves; *curve; curve++) {
		if ((*curve)->dp == dp) {
			break;
		}
	}
	if (!*curve) {
		dropbear_exit("ECC error");
	}
	return *curve;
}

void buf_put_ecc_raw_pubkey_string(buffer *buf, ecc_key *key) {
	if (key->point_len != (unsigned int)key->dp->size * 2 + 1) {
		dropbear_exit("ECC error");
	}
	buf_putstring(buf, (const char*)key->point, key->point_len);
}

/* the point Q, uncompressed (RFC 5656 section 3.1): a key that verifies */
ecc_key * buf_get_ecc_raw_pubkey(buffer *buf, const struct dropbear_ecc_curve *curve) {
	ecc_key *key;
	const unsigned int size = curve->dp->size;

	buf_setpos(buf, 0);
	if (buf->len != 1 + 2 * size || buf->data[0] != 4) {
		if (buf->len && (buf->data[0] == 2 || buf->data[0] == 3)) {
			dropbear_log(LOG_WARNING, "Dropbear doesn't support ECC point compression");
		}
		return NULL;
	}
	key = m_malloc(sizeof(*key));
	memset(key, 0, sizeof(*key));
	key->dp = curve->dp;
	key->type = PK_PUBLIC;
	memcpy(key->point, buf->data, buf->len);
	key->point_len = buf->len;
	/* tls.lib refuses a point not on the curve */
	key->pub = hv_ec_public(curve->dp->keytype, key->point, key->point_len);
	if (key->pub == NULL) {
		m_free(key);
		return NULL;
	}
	return key;
}

/* the scalar, as an mpint: kept, and turned into tls.lib's key when it first signs (ecdsa.c) */
int buf_get_ecc_privkey_string(buffer *buf, ecc_key *key) {
	if (key->k == NULL) {
		m_mp_alloc_init_multi((mp_int**)&key->k, NULL);
	}
	if (buf_getmpint(buf, (mp_int*)key->k) != DROPBEAR_SUCCESS) {
		return DROPBEAR_FAILURE;
	}
	key->type = PK_PRIVATE;
	return DROPBEAR_SUCCESS;
}

/* ECDH: pub_key's point times priv_key's ephemeral scalar (made by ecc_make_key_ex): K, the X coordinate */
mp_int * dropbear_ecc_shared_secret(ecc_key *pub_key, const ecc_key *priv_key) {
	unsigned char k[66];
	unsigned int n;
	mp_int *K = NULL;

	if (pub_key->dp != priv_key->dp || priv_key->ka == NULL) {
		dropbear_exit("ECC error");
	}
	n = hv_ecdh_agree(priv_key->ka, pub_key->point, pub_key->point_len, k, sizeof(k));
	if (n == 0) {
		dropbear_exit("ECC error");
	}
	m_mp_alloc_init_multi(&K, NULL);
	bytes_to_mp(K, k, n);
	m_burn(k, sizeof(k));
	return K;
}

#endif /* DROPBEAR_ECC */
