/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 *
 * hirav/sshd/svr-chansession.c -- in place of Dropbear's src/svr-chansession.c on
 * Hira-V: a "session" channel's requests, its program started by session.cpp
 * (hv_session.h) instead of fork() and exec(), with no pty device.
 *
 *   pty-req        the terminal's size kept; this end will edit lines (session.cpp)
 *   window-change  `control`'s "size COLS ROWS" to the shell
 *   shell          Shell.app
 *   exec           `sh -c COMMAND` (Shell.app's)
 *   signal         INT, TERM, KILL, QUIT, HUP: `control`'s "interrupt"
 *   subsystem      sftp: the SFTP server in this process (sftp.cpp, hv_sftp.h), if app.cfg's sftp is on;
 *                  any other refused
 *   env, x11-req, auth-agent-req: refused
 *
 * authorized_keys options are kept as upstream keeps them: command= forces the
 * command (the client's goes nowhere), no-pty refuses pty-req.
 */
#include "includes.h"
#include "packet.h"
#include "buffer.h"
#include "session.h"
#include "dbutil.h"
#include "channel.h"
#include "chansession.h"
#include "ssh.h"
#include "runopts.h"
#include "auth.h"
#include "hv_session.h"
#include "hv_sftp.h"

struct hv_chansess {
	struct ChanSess cs;          /* upstream's, for svr_pubkey_set_forced_command */
	struct hv_session *hv;
	struct hv_sftp *sftp;          /* a `subsystem sftp` instead of a program */
	int started, pty;
	unsigned cols, rows;
};

static int newchansess(struct Channel *channel);
static int sesscheckclose(struct Channel *channel);
static void chansessionrequest(struct Channel *channel);
static void closechansess(const struct Channel *channel);
static void cleanupchansess(const struct Channel *channel);

const struct ChanType svrchansess = {
	"session",
	newchansess,
	sesscheckclose,
	chansessionrequest,
	closechansess,
	cleanupchansess
};

/* No child processes to reap, no SIGCHLD: session.cpp polls its program. */
void svr_chansessinitialise(void) {
	svr_ses.childpids = NULL;
	svr_ses.childpidsize = 0;
	svr_ses.lastexit.exitpid = -1;
}
void svr_chansess_checksignal(void) {}

static int newchansess(struct Channel *channel) {
	struct hv_chansess *s = m_malloc(sizeof *s);
	memset(s, 0, sizeof *s);
	s->cs.master = s->cs.slave = -1;
	s->cs.exit.exitpid = -1;
	s->cols = 80;
	s->rows = 24;
	s->hv = hv_session_new();
	if (!s->hv) {
		m_free(s);
		return SSH_OPEN_RESOURCE_SHORTAGE;
	}
	channel->typedata = s;
	channel->prio = DROPBEAR_PRIO_LOWDELAY;
	return 0;
}

/* The channel may close once the program has ended (and what it said is read: session.cpp's EOF). */
static int sesscheckclose(struct Channel *channel) {
	struct hv_chansess *s = channel->typedata;
	int code = 0;
	if (!s->started) return 1;
	if (s->cs.exit.exitpid == -1 && (s->sftp ? hv_sftp_ended(s->sftp, &code) : hv_session_ended(s->hv, &code))) {
		s->cs.exit.exitpid = 1;
		s->cs.exit.exitstatus = code;
		s->cs.exit.exitsignal = -1;
		channel->flushing = 1;
	}
	return s->cs.exit.exitpid != -1;
}

static int sessionpty(struct hv_chansess *s) {
	unsigned int termlen;
	if (!svr_pubkey_allows_pty() || s->pty || s->started) return DROPBEAR_FAILURE;
	s->cs.term = buf_getstring(ses.payload, &termlen);
	if (termlen > MAX_TERM_LEN) {
		m_free(s->cs.term);
		return DROPBEAR_FAILURE;
	}
	s->cols = buf_getint(ses.payload);
	s->rows = buf_getint(ses.payload);
	/* pixel width and height, then the terminal modes: not used (this end edits lines its own way) */
	s->pty = 1;
	hv_session_pty(s->hv, s->cols, s->rows);
	return DROPBEAR_SUCCESS;
}

static int sessionwinchange(struct hv_chansess *s) {
	if (!s->pty) return DROPBEAR_FAILURE;
	s->cols = buf_getint(ses.payload);
	s->rows = buf_getint(ses.payload);
	hv_session_size(s->hv, s->cols, s->rows);
	return DROPBEAR_SUCCESS;
}

static int sessionsignal(struct hv_chansess *s) {
	char *name;
	int ok;
	if (!s->started || svr_opts.forced_command || svr_pubkey_has_forced_command()) return DROPBEAR_FAILURE;
	name = buf_getstring(ses.payload, NULL);
	ok = !strcmp(name, "INT") || !strcmp(name, "TERM") || !strcmp(name, "KILL") || !strcmp(name, "QUIT")
		|| !strcmp(name, "HUP");
	m_free(name);
	if (!ok) return DROPBEAR_FAILURE;
	hv_session_interrupt(s->hv);
	return DROPBEAR_SUCCESS;
}

static int sessioncommand(struct Channel *channel, struct hv_chansess *s, int iscmd) {
	unsigned int cmdlen = 0;
	int fds[3];
	const char *why = "";
	if (s->started) return DROPBEAR_FAILURE;                  /* one command a channel */
	if (iscmd && s->cs.cmd == NULL) {
		s->cs.cmd = buf_getstring(ses.payload, &cmdlen);
		if (cmdlen > MAX_CMD_LEN) {
			m_free(s->cs.cmd);
			return DROPBEAR_FAILURE;
		}
	}
	if (svr_opts.forced_command) {
		s->cs.original_command = s->cs.cmd ? s->cs.cmd : m_strdup("");
		s->cs.cmd = m_strdup(svr_opts.forced_command);
	} else {
		svr_pubkey_set_forced_command(&s->cs);
	}
#if LOG_COMMANDS
	dropbear_log(LOG_INFO, "User %s executing %s", ses.authstate.pw_name, s->cs.cmd ? s->cs.cmd : "a shell");
#endif
	if (hv_session_start(s->hv, s->cs.cmd, fds, &why) != 0) {
		dropbear_log(LOG_WARNING, "Session not started: %s", why);
		m_free(s->cs.cmd);
		return DROPBEAR_FAILURE;
	}
	s->started = 1;
	s->cs.pid = 1;
	channel->writefd = fds[0];
	channel->readfd = fds[1];
	channel->errfd = fds[2];                                 /* -1 (closed) with a pty: stderr comes with stdout */
	channel->bidir_fd = 0;
	ses.maxfd = MAX(ses.maxfd, channel->writefd);
	ses.maxfd = MAX(ses.maxfd, channel->readfd);
	ses.maxfd = MAX(ses.maxfd, channel->errfd);
	if (!s->pty) {
		channel->prio = DROPBEAR_PRIO_NORMAL;
		update_channel_prio();
	}
	return DROPBEAR_SUCCESS;
}

/* `subsystem sftp`: the engine started in this process (no program, no pty). A forced command (authorized_keys'
   command=, the server's own) refuses it, as it refuses a client's command. */
static int sessionsubsystem(struct Channel *channel, struct hv_chansess *s) {
	unsigned int len;
	int fds[3];
	char *name;
	int ok;
	if (s->started) return DROPBEAR_FAILURE;
	name = buf_getstring(ses.payload, &len);
	ok = len == 4 && !strcmp(name, "sftp");
	m_free(name);
	if (!ok || svr_opts.forced_command || svr_pubkey_has_forced_command()) return DROPBEAR_FAILURE;
	s->sftp = hv_sftp_start(fds);
	if (!s->sftp) {
		dropbear_log(LOG_WARNING, "SFTP not started (sftp = off in app.cfg, or no memory)");
		return DROPBEAR_FAILURE;
	}
	s->started = 1;
	s->cs.pid = 1;
	channel->writefd = fds[0];
	channel->readfd = fds[1];
	channel->errfd = -1;
	channel->bidir_fd = 0;
	ses.maxfd = MAX(ses.maxfd, channel->writefd);
	ses.maxfd = MAX(ses.maxfd, channel->readfd);
	channel->prio = DROPBEAR_PRIO_NORMAL;
	update_channel_prio();
	return DROPBEAR_SUCCESS;
}

static void chansessionrequest(struct Channel *channel) {
	unsigned int typelen;
	char *type = buf_getstring(ses.payload, &typelen);
	const unsigned char wantreply = buf_getbool(ses.payload);
	struct hv_chansess *s = channel->typedata;
	int ret = DROPBEAR_FAILURE;

	if (typelen <= MAX_NAME_LEN && s != NULL) {
		if (strcmp(type, "window-change") == 0) ret = sessionwinchange(s);
		else if (strcmp(type, "shell") == 0) ret = sessioncommand(channel, s, 0);
		else if (strcmp(type, "pty-req") == 0) ret = sessionpty(s);
		else if (strcmp(type, "exec") == 0) ret = sessioncommand(channel, s, 1);
		else if (strcmp(type, "signal") == 0) ret = sessionsignal(s);
		else if (strcmp(type, "subsystem") == 0) ret = sessionsubsystem(channel, s);
		/* env, x11-req, auth-agent-req@openssh.com: not here */
	}
	if (wantreply) {
		if (ret == DROPBEAR_SUCCESS) send_msg_channel_success(channel);
		else send_msg_channel_failure(channel);
	}
	m_free(type);
}

/* Before the channel's close: the program's exit status. */
static void closechansess(const struct Channel *channel) {
	const struct hv_chansess *s = channel->typedata;
	if (s == NULL || s->cs.exit.exitpid == -1) return;
	CHECKCLEARTOWRITE();
	buf_putbyte(ses.writepayload, SSH_MSG_CHANNEL_REQUEST);
	buf_putint(ses.writepayload, channel->remotechan);
	buf_putstring(ses.writepayload, "exit-status", 11);
	buf_putbyte(ses.writepayload, 0);
	buf_putint(ses.writepayload, s->cs.exit.exitstatus);
	encrypt_packet();
}

static void cleanupchansess(const struct Channel *channel) {
	struct hv_chansess *s = channel->typedata;
	if (s == NULL) return;
	hv_session_free(s->hv);                                 /* the program ended if it still runs */
	hv_sftp_free(s->sftp);
	m_free(s->cs.cmd);
	m_free(s->cs.term);
	m_free(s->cs.original_command);
	m_free(s);
}
