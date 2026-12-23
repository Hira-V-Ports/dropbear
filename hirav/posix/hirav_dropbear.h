/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */
/* hirav/posix/hirav_dropbear.h -- included before every Dropbear source on Hira-V (-include): what newlib's
   headers do not declare, or declare only under feature macros, and Dropbear calls. hirav/posix/ defines them. */
#ifndef HIRAV_DROPBEAR_H
#define HIRAV_DROPBEAR_H
#include <sys/types.h>
#include <time.h>
#include <stddef.h>
#ifdef __cplusplus
extern "C" {
#endif
int nanosleep(const struct timespec *req, struct timespec *rem);
char *basename(char *path);
char *dirname(char *path);
int clock_gettime(clockid_t id, struct timespec *ts);
int fsync(int fd);
int isatty(int fd);
int setsid(void);
int gethostname(char *name, size_t len);
char *getpass(const char *prompt);       /* SSH.app's, hirav/ssh/ssh.cpp: the terminal not echoing */
#ifdef __cplusplus
}
#endif
#endif
