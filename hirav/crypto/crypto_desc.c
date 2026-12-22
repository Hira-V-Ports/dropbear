/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 *
 * hirav/crypto/crypto_desc.c -- Hira-V's in place of Dropbear's
 * src/crypto_desc.c and ltc_prng.c: nothing to register (the shim knows its
 * hashes and AES by name: ltc_shim.cpp), and no LibTomCrypt PRNG (random bytes are
 * the kernel's: dbrandom.c).
 */
#include "includes.h"
#include "dbutil.h"
#include "crypto_desc.h"
#include "ecc.h"

int dropbear_ltc_prng = -1;

void crypto_init(void) {
	if (find_cipher("aes") < 0 || find_hash("sha256") < 0) {
		dropbear_exit("Error registering crypto");
	}
#if DROPBEAR_ECC
	dropbear_ecc_fill_dp();
#endif
}

void hv_crypto_fatal(const char *what) {
	dropbear_exit("%s", what);
}
