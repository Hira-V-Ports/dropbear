/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */
/* hirav/include/dirent.h -- not used by what Hira-V builds of Dropbear: declared so includes.h compiles */
#ifndef HIRAV_DIRENT_H
#define HIRAV_DIRENT_H
typedef struct hirav_dir DIR;
struct dirent { char d_name[256]; };
#ifdef __cplusplus
extern "C" {
#endif
DIR *opendir(const char *path);
struct dirent *readdir(DIR *d);
int closedir(DIR *d);
#ifdef __cplusplus
}
#endif
#endif
