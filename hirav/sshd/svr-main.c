/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 *
 * hirav/sshd/svr-main.c -- in place of Dropbear's src/svr-main.c on Hira-V: only
 * inetd's way (one connection, on stdin and stdout, the process the kernel's
 * tcp-listen started for it: sshd.cpp), no signals, no listening of its own. Also
 * the host keys' first making, for the service (sshd.cpp).
 */
#include "includes.h"
#include "dbutil.h"
#include "session.h"
#include "buffer.h"
#include "signkey.h"
#include "runopts.h"
#include "dbrandom.h"
#include "crypto_desc.h"
#include "gensignkey.h"

/* svr-session.c's */
void svr_dropbear_exit(int exitcode, const char *format, va_list param) ATTRIB_NORETURN;
void svr_dropbear_log(int priority, const char *format, va_list param);

int hirav_sshd_session(int argc, char **argv) {
	_dropbear_exit = svr_dropbear_exit;
	_dropbear_log = svr_dropbear_log;
	if (argc < 1) dropbear_exit("Bad argc");
	svr_getopts(argc, argv);
	if (!svr_opts.inetdmode) dropbear_exit("SSH-Server runs a session with -i only");
#ifndef DISABLE_SYSLOG
	if (opts.usingsyslog) startsyslog(PROGNAME);
#endif
	crypto_init();
	load_all_hostkeys();
	seedrandom();
	{
		char *host = NULL, *port = NULL;
		get_socket_address(0, NULL, NULL, &host, &port, 0);
		dropbear_log(LOG_INFO, "Connection from %s:%s", host, port);
		m_free(host);
		m_free(port);
	}
	svr_session(0, -1);                                     /* never returns: dropbear_exit/close end it */
	return 0;
}

/* A host key at `path` made if there is none (kind: "ed25519", "ecdsa" (P-256) or "rsa" (2048 bits)): 1 made,
   0 there already, -1 failed. */
int hirav_sshd_hostkey(const char *path, const char *kind) {
	struct stat st;
	enum signkey_type type;
	int bits;
	if (stat(path, &st) == 0) return 0;
	if (!strcmp(kind, "ed25519")) { type = DROPBEAR_SIGNKEY_ED25519; bits = 256; }
	else if (!strcmp(kind, "ecdsa")) { type = DROPBEAR_SIGNKEY_ECDSA_NISTP256; bits = 256; }
	else if (!strcmp(kind, "rsa")) { type = DROPBEAR_SIGNKEY_RSA; bits = 2048; }
	else return -1;
	crypto_init();
	seedrandom();
	return signkey_generate(type, bits, path, 1) == DROPBEAR_SUCCESS ? 1 : -1;
}
