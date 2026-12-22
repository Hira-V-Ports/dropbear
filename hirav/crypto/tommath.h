/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 *
 * hirav/crypto/tommath.h -- the part of LibTomMath's interface Dropbear's own
 * files call, for Hira-V (not LibTomMath). An mp_int here is a CONTAINER: a
 * non-negative big-endian magnitude, read from and written to SSH's wire form
 * (buffer.c's mpint, bignum.c, the shared secret K in the exchange hash). It does
 * no arithmetic -- the arithmetic of RSA, ECDSA and key agreement is tls.lib's
 * (hirav/crypto/rsa.c, ecc.c, ecdsa.c) -- so a Dropbear file that tried any
 * would not link. Implemented in ltc_shim.cpp.
 */
#ifndef HIRAV_TOMMATH_H
#define HIRAV_TOMMATH_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef int mp_err;
typedef int mp_ord;
#define MP_OKAY  0
#define MP_ERR  -1
#define MP_MEM  -2
#define MP_VAL  -3
#define MP_LT   -1
#define MP_EQ    0
#define MP_GT    1
#define MP_ZPOS  0
#define MP_NEG   1
#define MP_YES   1
#define MP_NO    0

typedef struct mp_int_s {    /* LibTomMath's field order: Dropbear's DEF_MP_INT initialises {used, alloc, sign, dp} */
	int used;            /* the magnitude's bytes (0: zero) */
	int alloc;
	int sign;            /* always MP_ZPOS: SSH's negative mpints are refused where they are read */
	unsigned char *dp;   /* the magnitude, big-endian, no leading zeros */
} mp_int;

mp_err mp_init(mp_int *a);
mp_err mp_init_multi(mp_int *a, ...);           /* NULL-terminated */
void   mp_clear(mp_int *a);                     /* zeroed, then freed */
void   mp_clear_multi(mp_int *a, ...);
void   mp_zero(mp_int *a);
mp_err mp_copy(const mp_int *a, mp_int *b);
mp_err mp_from_ubin(mp_int *a, const unsigned char *buf, size_t size);
mp_err mp_to_ubin(const mp_int *a, unsigned char *buf, size_t maxlen, size_t *written);
size_t mp_ubin_size(const mp_int *a);
int    mp_count_bits(const mp_int *a);
mp_ord mp_cmp(const mp_int *a, const mp_int *b);
mp_err mp_set_u32(mp_int *a, uint32_t v);

#define mp_iszero(a) ((a)->used == 0)
#define mp_isneg(a)  ((a)->sign == MP_NEG)

#ifdef __cplusplus
}
#endif

#endif /* HIRAV_TOMMATH_H */
