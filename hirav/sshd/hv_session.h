/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 *
 * hirav/sshd/hv_session.h -- an SSH session channel's program on Hira-V
 * (session.cpp), for svr-chansession.c: Shell.app (or `sh -c COMMAND`) started
 * held, its stdio linked to a stream-graph node of this process's own, as Telnetd
 * does. Dropbear sees three descriptors (posix.cpp's table): the program's stdin
 * to write, its stdout and stderr to read. With a pty the far end is a terminal
 * and this end edits its lines (there is no tty layer): echo, Backspace, Ctrl+U,
 * Ctrl+C as `control`'s "interrupt", Ctrl+D the end of input, and '\n' out as
 * "\r\n"; its stderr then comes with its stdout.
 */
#ifndef HV_SESSION_H
#define HV_SESSION_H
#ifdef __cplusplus
extern "C" {
#endif

struct hv_session;
struct hv_session *hv_session_new(void);
void hv_session_pty(struct hv_session *s, unsigned cols, unsigned rows);
void hv_session_size(struct hv_session *s, unsigned cols, unsigned rows);
/* The program started: cmd NULL a shell, else `sh -c cmd`. fds: [0] its stdin (write), [1] its stdout (read),
   [2] its stderr (read; -1 with a pty). 0, or -1 with a reason in why. */
int hv_session_start(struct hv_session *s, const char *cmd, int fds[3], const char **why);
void hv_session_interrupt(struct hv_session *s);
/* 1 once the program has ended (*code its exit code), else 0. */
int hv_session_ended(struct hv_session *s, int *code);
/* The program ended if it still runs; the session freed once its descriptors are closed too. */
void hv_session_free(struct hv_session *s);

#ifdef __cplusplus
}
#endif
#endif
