/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 *
 * hirav/crypto/ecdsa.c -- Hira-V's in place of Dropbear's src/ecdsa.c: the
 * same functions (ecdsa.h) and forms (RFC 5656), keys and signatures tls.lib's.
 * A key read from a file keeps its scalar (key->k) until it first signs; a key
 * made here (gen_ecdsa_priv_key) is tls.lib's from the start.
 */
#include "includes.h"
#include "dbutil.h"
#include "bignum.h"
#include "ecc.h"
#include "ecdsa.h"
#include "signkey.h"
#include "hv_crypto.h"

#if DROPBEAR_ECDSA

int signkey_is_ecdsa(enum signkey_type type) {
	return type == DROPBEAR_SIGNKEY_ECDSA_NISTP256
		|| type == DROPBEAR_SIGNKEY_ECDSA_NISTP384
		|| type == DROPBEAR_SIGNKEY_ECDSA_NISTP521;
}

enum signkey_type ecdsa_signkey_type(const ecc_key * key) {
#if DROPBEAR_ECC_256
	if (key->dp == ecc_curve_nistp256.dp) {
		return DROPBEAR_SIGNKEY_ECDSA_NISTP256;
	}
#endif
#if DROPBEAR_ECC_384
	if (key->dp == ecc_curve_nistp384.dp) {
		return DROPBEAR_SIGNKEY_ECDSA_NISTP384;
	}
#endif
	return DROPBEAR_SIGNKEY_NONE;
}

static int scheme_of(const ecc_key *key) {
	return key->dp->size == 48 ? HV_SIG_ECDSA_SHA384 : HV_SIG_ECDSA_SHA256;
}

ecc_key *gen_ecdsa_priv_key(unsigned int bit_size) {
	const ltc_ecc_set_type *dp = NULL;
	ecc_key *key;
	hv_private *priv;
	unsigned char d[48];
	unsigned int n;

	switch (bit_size) {
#if DROPBEAR_ECC_256
		case 256: dp = ecc_curve_nistp256.dp; break;
#endif
#if DROPBEAR_ECC_384
		case 384: dp = ecc_curve_nistp384.dp; break;
#endif
	}
	if (!dp) {
		dropbear_exit("Key size %d isn't valid", bit_size);
	}
	priv = hv_generate(dp->keytype, 0);
	if (priv == NULL) {
		dropbear_exit("ECC error");
	}
	key = m_malloc(sizeof(*key));
	memset(key, 0, sizeof(*key));
	key->dp = dp;
	key->type = PK_PRIVATE;
	key->priv = priv;
	key->point_len = hv_private_part(priv, 1, key->point, sizeof(key->point));
	n = hv_private_part(priv, 0, d, sizeof(d));
	if (key->point_len != (unsigned int)dp->size * 2 + 1 || n == 0) {
		dropbear_exit("ECC error");
	}
	key->pub = hv_ec_public(dp->keytype, key->point, key->point_len);
	m_mp_alloc_init_multi((mp_int**)&key->k, NULL);
	bytes_to_mp((mp_int*)key->k, d, n);
	m_burn(d, sizeof(d));
	return key;
}

ecc_key *buf_get_ecdsa_pub_key(buffer* buf) {
	unsigned char *key_ident = NULL, *identifier = NULL;
	unsigned int key_ident_len, identifier_len;
	buffer *q_buf = NULL;
	struct dropbear_ecc_curve **curve;
	ecc_key *new_key = NULL;

	key_ident = (unsigned char*)buf_getstring(buf, &key_ident_len);   /* "ecdsa-sha2-[identifier]" */
	identifier = (unsigned char*)buf_getstring(buf, &identifier_len); /* "[identifier]" */
	if (key_ident_len != identifier_len + strlen("ecdsa-sha2-")
	 || memcmp(key_ident, "ecdsa-sha2-", strlen("ecdsa-sha2-")) != 0
	 || memcmp(&key_ident[strlen("ecdsa-sha2-")], identifier, identifier_len) != 0) {
		goto out;
	}
	for (curve = dropbear_ecc_curves; *curve; curve++) {
		if (strcmp((char*)identifier, (*curve)->name) == 0) {
			break;
		}
	}
	if (!*curve) {
		goto out;
	}
	q_buf = buf_getstringbuf(buf);                                    /* Q */
	new_key = buf_get_ecc_raw_pubkey(q_buf, *curve);
out:
	m_free(key_ident);
	m_free(identifier);
	if (q_buf) {
		buf_free(q_buf);
	}
	return new_key;
}

ecc_key *buf_get_ecdsa_priv_key(buffer *buf) {
	ecc_key *new_key = buf_get_ecdsa_pub_key(buf);
	if (!new_key) {
		return NULL;
	}
	if (buf_get_ecc_privkey_string(buf, new_key) != DROPBEAR_SUCCESS) {
		ecc_free(new_key);
		m_free(new_key);
		return NULL;
	}
	return new_key;
}

void buf_put_ecdsa_pub_key(buffer *buf, ecc_key *key) {
	struct dropbear_ecc_curve *curve = curve_for_dp(key->dp);
	char key_ident[30];
	snprintf(key_ident, sizeof(key_ident), "ecdsa-sha2-%s", curve->name);
	buf_putstring(buf, key_ident, strlen(key_ident));
	buf_putstring(buf, curve->name, strlen(curve->name));
	buf_put_ecc_raw_pubkey_string(buf, key);
}

void buf_put_ecdsa_priv_key(buffer *buf, ecc_key *key) {
	buf_put_ecdsa_pub_key(buf, key);
	buf_putmpint(buf, (mp_int*)key->k);
}

/* string "ecdsa-sha2-[identifier]", string (mpint r, mpint s) */
void buf_put_ecdsa_sign(buffer *buf, const ecc_key *cKey, const buffer *data_buf) {
	ecc_key *key = (ecc_key*)cKey;
	struct dropbear_ecc_curve *curve = curve_for_dp(key->dp);
	const unsigned int size = key->dp->size;
	unsigned char sig[96];
	char key_ident[30];
	buffer *sigbuf;
	mp_int r, s;

	if (key->priv == NULL) {
		mp_int *d = (mp_int*)key->k;
		if (d == NULL || d->used == 0) {
			dropbear_exit("ECC error");
		}
		key->priv = hv_ec_private(key->dp->keytype, d->dp, d->used, key->point, key->point_len);
		if (key->priv == NULL) {
			dropbear_exit("ECDSA key unusable");
		}
	}
	if (hv_sign(key->priv, scheme_of(key), data_buf->data, data_buf->len, sig, sizeof(sig)) != 2 * size) {
		dropbear_exit("ECDSA signing failed");
	}
	m_mp_init_multi(&r, &s, NULL);
	bytes_to_mp(&r, sig, size);
	bytes_to_mp(&s, sig + size, size);
	snprintf(key_ident, sizeof(key_ident), "ecdsa-sha2-%s", curve->name);
	buf_putstring(buf, key_ident, strlen(key_ident));
	sigbuf = buf_new(200);
	buf_putmpint(sigbuf, &r);
	buf_putmpint(sigbuf, &s);
	buf_putbufstring(buf, sigbuf);
	buf_free(sigbuf);
	mp_clear_multi(&r, &s, NULL);
}

/* buf is positioned at the signature blob (after its name): string (mpint r, mpint s) */
int buf_ecdsa_verify(buffer *buf, const ecc_key *key, const buffer *data_buf) {
	const unsigned int size = key->dp->size;
	unsigned char sig[96];
	unsigned int sig_len, sig_pos;
	int ret = DROPBEAR_FAILURE;
	mp_int r, s;

	if (key->pub == NULL) {
		return DROPBEAR_FAILURE;
	}
	m_mp_init_multi(&r, &s, NULL);
	sig_len = buf_getint(buf);
	sig_pos = buf->pos;
	if (buf_getmpint(buf, &r) != DROPBEAR_SUCCESS
	 || buf_getmpint(buf, &s) != DROPBEAR_SUCCESS
	 || buf->pos - sig_pos != sig_len
	 || mp_iszero(&r) || mp_iszero(&s)
	 || mp_ubin_size(&r) > size || mp_ubin_size(&s) > size) {
		goto out;
	}
	/* r || s, each the curve's size */
	memset(sig, 0, sizeof(sig));
	memcpy(sig + size - r.used, r.dp, r.used);
	memcpy(sig + 2 * size - s.used, s.dp, s.used);
	if (hv_verify(key->pub, scheme_of(key), data_buf->data, data_buf->len, sig, 2 * size) == 0) {
		ret = DROPBEAR_SUCCESS;
	}
out:
	mp_clear_multi(&r, &s, NULL);
	return ret;
}

#endif /* DROPBEAR_ECDSA */
