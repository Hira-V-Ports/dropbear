/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 *
 * hirav/sshd/svr-main.c -- in place of Dropbear's src/svr-main.c on Hira-V: only
 * inetd's way (one connection, on stdin and stdout, the process the kernel's
 * tcp-listen started for it: sshd.cpp), no signals, no listening of its own. Also
 * the host keys' and the system's own user key's first making, for the service (sshd.cpp).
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
	if (!svr_opts.inetdmode) dropbear_exit("sshd runs a session with -i only");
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

/* The public half of the key at `path`, in OpenSSH's form ("ssh-ed25519 AAAA... hira-v@hira-v", as dropbearkey prints
   it), written to `pub` (which must not exist). 0, or -1. */
static int write_pub(const char *path, const char *pub) {
	buffer *kb = buf_new(MAX_PRIVKEY_SIZE), *pb = NULL;
	sign_key *key = new_sign_key();
	enum signkey_type type = DROPBEAR_SIGNKEY_ANY;
	unsigned char b64[MAX_PUBKEY_SIZE * 2];
	unsigned long b64len = sizeof b64;
	char host[64] = "hira-v", line[MAX_PUBKEY_SIZE * 2 + 160];
	struct passwd *pw = getpwuid(getuid());
	int fd = -1, n, ret = -1;
	unsigned int len;
	if (buf_readfile(kb, path) != DROPBEAR_SUCCESS) goto out;
	buf_setpos(kb, 0);
	if (buf_get_priv_key(kb, key, &type) != DROPBEAR_SUCCESS) goto out;
	pb = buf_new(MAX_PUBKEY_SIZE);
	buf_put_pub_key(pb, key, type);
	buf_setpos(pb, 4);                                          /* past the blob's length */
	len = pb->len - pb->pos;
	if (base64_encode(buf_getptr(pb, len), len, b64, &b64len) != CRYPT_OK) goto out;
	gethostname(host, sizeof host);
	host[sizeof host - 1] = 0;
	n = snprintf(line, sizeof line, "%s %s %s@%s\n", signkey_name_from_type(type, NULL), (const char *)b64,
	             pw ? pw->pw_name : "hira-v", host);
	if (n <= 0 || n >= (int)sizeof line) goto out;
	fd = open(pub, O_WRONLY | O_CREAT | O_EXCL, 0644);
	if (fd < 0) goto out;
	if (write(fd, line, (size_t)n) == n) ret = 0;
	close(fd);
	if (ret) unlink(pub);
out:
	buf_burn_free(kb);
	if (pb) buf_free(pb);
	sign_key_free(key);
	return ret;
}

/* The system's own user key at `path` (ed25519, Dropbear's format, as `ssh --keygen` makes it: ssh.app logs in with
   it) and its public half at path.pub, OpenSSH's form, for the far ends' authorized_keys: each made if missing (a
   .pub alone missing is made from the key). 1 made, 0 both there, -1 failed. */
int hirav_sshd_userkey(const char *path) {
	struct stat st;
	char pub[128];
	int made = 0;
	if (snprintf(pub, sizeof pub, "%s.pub", path) >= (int)sizeof pub) return -1;
	if (stat(path, &st) != 0) {
		crypto_init();
		seedrandom();
		if (signkey_generate(DROPBEAR_SIGNKEY_ED25519, 256, path, 1) != DROPBEAR_SUCCESS) return -1;
		made = 1;
	}
	if (stat(pub, &st) == 0) return made;
	return write_pub(path, pub) == 0 ? 1 : -1;
}
