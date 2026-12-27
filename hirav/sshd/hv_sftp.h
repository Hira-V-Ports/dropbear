/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 *
 * hirav/sshd/hv_sftp.h -- a session channel's `subsystem sftp` on Hira-V (sftp.cpp), for svr-chansession.c: the
 * SFTP server engine (Hira-V's lib/sftp, over its files) in this process, no program started. Dropbear sees two
 * descriptors (posix.cpp's table): the client's bytes go in through one, the replies come out of the other.
 */
#ifndef HV_SFTP_H
#define HV_SFTP_H
#ifdef __cplusplus
extern "C" {
#endif

/* app.cfg's `sftp` (sshd.cpp sets it): 0 refuses the subsystem */
extern int hv_sftp_enabled;

struct hv_sftp;
/* The engine started: fds[0] the client's bytes in (write), fds[1] the replies (read), fds[2] -1. Null if not. */
struct hv_sftp *hv_sftp_start(int fds[3]);
/* 1 once the client has ended its side and every reply is taken (*code: 0, or 1 after a protocol error). */
int hv_sftp_ended(struct hv_sftp *s, int *code);
/* The channel is done with it; freed once its descriptors are closed too. */
void hv_sftp_free(struct hv_sftp *s);

#ifdef __cplusplus
}
#endif
#endif
