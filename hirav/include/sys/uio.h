/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */
/* hirav/include/sys/uio.h -- struct iovec, for netio.h's declarations (Dropbear writes without writev here) */
#ifndef HIRAV_SYS_UIO_H
#define HIRAV_SYS_UIO_H
#include <stddef.h>
struct iovec { void *iov_base; size_t iov_len; };
#endif
