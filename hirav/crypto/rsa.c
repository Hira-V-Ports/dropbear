/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 *
 * hirav/crypto/rsa.c -- Hira-V's in place of Dropbear's src/rsa.c (and
 * genrsa.c): the same functions (rsa.h, genrsa.h), the same wire and key-file
 * forms, the arithmetic tls.lib's (hv_crypto.h): rsa-sha2-256 signatures made and
 * checked by Mbed TLS rather than by Dropbear's own LibTomMath exponentiation.
 * An mp_int here only carries a number's bytes (hirav/crypto/tommath.h).
 */
#include "includes.h"
#include "dbutil.h"
#include "bignum.h"
#include "rsa.h"
#include "genrsa.h"
#include "buffer.h"
#include "ssh.h"
#include "hv_crypto.h"

#if DROPBEAR_RSA

static int sig_scheme(enum signature_type sigtype) {
#if DROPBEAR_RSA_SHA256
	if (sigtype == DROPBEAR_SIGNATURE_RSA_SHA256) return HV_SIG_RSA_SHA256;
#endif
#if DROPBEAR_RSA_SHA1
	if (sigtype == DROPBEAR_SIGNATURE_RSA_SHA1) return HV_SIG_RSA_SHA1;
#endif
	return 0;
}

int buf_get_rsa_pub_key(buffer* buf, dropbear_rsa_key *key) {
	dropbear_assert(key != NULL);
	m_mp_alloc_init_multi(&key->e, &key->n, NULL);
	key->d = NULL;
	key->p = NULL;
	key->q = NULL;
	buf_incrpos(buf, 4+SSH_SIGNKEY_RSA_LEN); /* int + "ssh-rsa" */
	if (buf_getmpint(buf, key->e) == DROPBEAR_FAILURE
	 || buf_getmpint(buf, key->n) == DROPBEAR_FAILURE) {
		goto fail;
	}
	if (mp_count_bits(key->n) < MIN_RSA_KEYLEN) {
		dropbear_log(LOG_WARNING, "RSA key too short");
		goto fail;
	}
	if (mp_count_bits(key->e) > 64) {
		dropbear_log(LOG_WARNING, "RSA key bad e");
		goto fail;
	}
	return DROPBEAR_SUCCESS;
fail:
	m_mp_free_multi(&key->e, &key->n, NULL);
	return DROPBEAR_FAILURE;
}

int buf_get_rsa_priv_key(buffer* buf, dropbear_rsa_key *key) {
	dropbear_assert(key != NULL);
	if (buf_get_rsa_pub_key(buf, key) == DROPBEAR_FAILURE) {
		return DROPBEAR_FAILURE;
	}
	m_mp_alloc_init_multi(&key->d, &key->p, &key->q, NULL);
	if (buf_getmpint(buf, key->d) == DROPBEAR_FAILURE
	 || buf_getmpint(buf, key->p) == DROPBEAR_FAILURE   /* keys without p and q (Dropbear before 0.33) are refused */
	 || buf_getmpint(buf, key->q) == DROPBEAR_FAILURE) {
		m_mp_free_multi(&key->d, &key->p, &key->q, NULL);
		return DROPBEAR_FAILURE;
	}
	return DROPBEAR_SUCCESS;
}

void rsa_key_free(dropbear_rsa_key *key) {
	if (key == NULL) {
		return;
	}
	m_mp_free_multi(&key->d, &key->e, &key->p, &key->q, &key->n, NULL);
	m_free(key);
}

void buf_put_rsa_pub_key(buffer* buf, const dropbear_rsa_key *key) {
	dropbear_assert(key != NULL);
	buf_putstring(buf, SSH_SIGNKEY_RSA, SSH_SIGNKEY_RSA_LEN);
	buf_putmpint(buf, key->e);
	buf_putmpint(buf, key->n);
}

void buf_put_rsa_priv_key(buffer* buf, const dropbear_rsa_key *key) {
	dropbear_assert(key != NULL);
	buf_put_rsa_pub_key(buf, key);
	buf_putmpint(buf, key->d);
	buf_putmpint(buf, key->p);
	buf_putmpint(buf, key->q);
}

#if DROPBEAR_SIGNKEY_VERIFY
/* buf is positioned at the signature blob's length (after the signature name) */
int buf_rsa_verify(buffer * buf, const dropbear_rsa_key *key, enum signature_type sigtype, const buffer *data_buf) {
	unsigned int slen;
	int ret = DROPBEAR_FAILURE;
	hv_public *pub;
	const int scheme = sig_scheme(sigtype);

	dropbear_assert(key != NULL);
	slen = buf_getint(buf);
	if (scheme == 0 || slen != (unsigned int)mp_ubin_size(key->n) || slen != buf->len - buf->pos) {
		return DROPBEAR_FAILURE;
	}
	pub = hv_rsa_public(key->n->dp, key->n->used, key->e->dp, key->e->used);
	if (pub != NULL && hv_verify(pub, scheme, data_buf->data, data_buf->len, buf_getptr(buf, slen), slen) == 0) {
		ret = DROPBEAR_SUCCESS;
	}
	hv_public_free(pub);
	return ret;
}
#endif

void buf_put_rsa_sign(buffer* buf, const dropbear_rsa_key *key, enum signature_type sigtype, const buffer *data_buf) {
	const char *name = NULL;
	unsigned int namelen = 0, nsize, ssize, i;
	unsigned char *sig;
	hv_private *priv;
	const int scheme = sig_scheme(sigtype);

	dropbear_assert(key != NULL && key->d != NULL && key->p != NULL && key->q != NULL);
	if (scheme == 0) {
		dropbear_exit("RSA signature type unsupported");
	}
	priv = hv_rsa_private(key->n->dp, key->n->used, key->e->dp, key->e->used, key->d->dp, key->d->used,
			key->p->dp, key->p->used, key->q->dp, key->q->used);
	if (priv == NULL) {
		dropbear_exit("RSA key unusable");
	}
	nsize = mp_ubin_size(key->n);
	sig = m_malloc(nsize);
	ssize = hv_sign(priv, scheme, data_buf->data, data_buf->len, sig, nsize);
	hv_private_free(priv);
	if (ssize == 0 || ssize > nsize) {
		dropbear_exit("RSA signing failed");
	}
	name = signature_name_from_type(sigtype, &namelen);
	buf_putstring(buf, name, namelen);
	buf_putint(buf, nsize);
	for (i = ssize; i < nsize; i++) {      /* the signature is the modulus's length (RFC 8332): leading zeros */
		buf_putbyte(buf, 0x00);
	}
	buf_putbytes(buf, sig, ssize);
	m_burn(sig, nsize);
	m_free(sig);
}

/* genrsa.c's: a new key pair */
dropbear_rsa_key * gen_rsa_priv_key(unsigned int size) {
	dropbear_rsa_key *key;
	hv_private *priv;
	unsigned char *part;
	mp_int **dst[5];
	int i;

	if (size < 2048 || size > 4096 || (size % 16) != 0) {
		dropbear_exit("Bits must satisfy 2048 <= bits <= 4096, and be a multiple of 16");
	}
	priv = hv_generate(HV_KEY_RSA, size);
	if (priv == NULL) {
		dropbear_exit("RSA key generation failed");
	}
	key = m_malloc(sizeof(*key));
	m_mp_alloc_init_multi(&key->e, &key->n, &key->d, &key->p, &key->q, NULL);
	dst[0] = &key->n; dst[1] = &key->e; dst[2] = &key->d; dst[3] = &key->p; dst[4] = &key->q;
	part = m_malloc(600);
	for (i = 0; i < 5; i++) {
		const unsigned int n = hv_private_part(priv, i, part, 600);
		if (n == 0) {
			dropbear_exit("RSA key generation failed");
		}
		bytes_to_mp(*dst[i], part, n);
	}
	m_burn(part, 600);
	m_free(part);
	hv_private_free(priv);
	return key;
}

#endif /* DROPBEAR_RSA */
