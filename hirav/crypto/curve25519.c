/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 *
 * hirav/crypto/curve25519.c -- Hira-V's in place of Dropbear's src/curve25519.c
 * (TweetNaCl's): X25519 and Ed25519 (RFC 7748, RFC 8032) by Monocypher
 * (hv_crypto.h). kex-x25519.c, ed25519.c and gened25519.c are Dropbear's own,
 * unchanged, over these four functions.
 */
#include "includes.h"
#include "dbrandom.h"
#include "curve25519.h"
#include "hv_crypto.h"

#if DROPBEAR_CURVE25519_DEP || DROPBEAR_ED25519

void dropbear_curve25519_scalarmult(unsigned char *q, const unsigned char *n, const unsigned char *p) {
	hv_x25519(q, n, p);
}

#endif

#if DROPBEAR_ED25519

/* sk: a 32-byte seed from the kernel's generator; pk: its public key */
void dropbear_ed25519_make_key(unsigned char *pk, unsigned char *sk) {
	genrandom(sk, 32);
	hv_ed25519_public(pk, sk);
}

void dropbear_ed25519_sign(const unsigned char *m, unsigned long mlen, unsigned char *s, unsigned long *slen,
		const unsigned char *sk, const unsigned char *pk) {
	hv_ed25519_sign(s, sk, pk, m, (unsigned)mlen);
	*slen = 64;
}

int dropbear_ed25519_verify(const unsigned char *m, unsigned long mlen, const unsigned char *s, unsigned long slen,
		const unsigned char *pk) {
	if (slen != 64) {
		return -1;
	}
	return hv_ed25519_check(s, pk, m, (unsigned)mlen);
}

#endif /* DROPBEAR_ED25519 */
