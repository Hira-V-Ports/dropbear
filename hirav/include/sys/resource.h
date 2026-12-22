/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */
/* hirav/include/sys/resource.h -- no core dumps to limit: get/setrlimit succeed and do nothing */
#ifndef HIRAV_SYS_RESOURCE_H
#define HIRAV_SYS_RESOURCE_H
typedef unsigned long rlim_t;
struct rlimit { rlim_t rlim_cur, rlim_max; };
#define RLIMIT_CORE 4
#define RLIMIT_NOFILE 7
#define RLIM_INFINITY (~0UL)
#ifdef __cplusplus
extern "C" {
#endif
int getrlimit(int res, struct rlimit *r);
int setrlimit(int res, const struct rlimit *r);
#ifdef __cplusplus
}
#endif
#endif
