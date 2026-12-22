/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 *
 * hirav/crypto/dbrandom.c -- Hira-V's in place of Dropbear's src/dbrandom.c:
 * every random byte straight from the kernel's generator (u::random, through
 * tls.lib's Crypto::random: it waits until the generator is seeded). Dropbear's
 * own hash pool, seeded from /dev/urandom and the time, is not needed: there is
 * one source, and nothing is mixed in or kept here.
 */
#include "includes.h"
#include "dbutil.h"
#include "dbrandom.h"

void seedrandom(void) {
	unsigned char probe[1];
	if (hv_random(probe, sizeof(probe)) != 0) {     /* say so at once rather than mid-handshake */
		dropbear_exit("No entropy: the kernel's random generator gave nothing");
	}
	m_burn(probe, sizeof(probe));
}

void addrandom(const unsigned char * UNUSED(buf), unsigned int UNUSED(len)) {
}

void genrandom(unsigned char* buf, unsigned int len) {
	if (hv_random(buf, len) != 0) {
		dropbear_exit("No entropy: the kernel's random generator gave nothing");
	}
}

/* a random mpint below max: for DH and DSS, neither built on Hira-V */
void gen_random_mpint(const mp_int *UNUSED(max), mp_int *UNUSED(rand)) {
	dropbear_exit("gen_random_mpint: not built (no DH, no DSS)");
}
