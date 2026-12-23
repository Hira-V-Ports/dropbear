/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 *
 * hirav/ssh/auth_hint.c -- why a login could not go on, said before upstream's bare
 * "No auth methods could be used." (cli-session.c). Upstream's cli-session.c is built
 * with -Dcli_auth_try=hv_cli_auth_try (SSH.build.cfg, the host tests' ssh.mk), so the
 * one call it makes when the server has said no comes here: upstream's cli_auth_try()
 * as it is, and when it has nothing left to try, a line that names what is missing --
 *
 *   no key at all      none of /config/ssh/id_ed25519, id_ecdsa, id_rsa (nor -i): make
 *                      one with `ssh --keygen`, its public half to the far end's
 *                      authorized_keys
 *   keys refused       the far end did not take them: their public half
 *                      (`ssh --pubkey`) is not in its authorized_keys for that user
 *   nothing in common  the far end offers no method this client has
 *
 * Upstream's files are not changed (README.hira-v.md).
 */
#include "includes.h"
#include "session.h"
#include "auth.h"
#include "runopts.h"

int cli_auth_try(void);
int hv_cli_auth_try(void);

static int started;
static int keys_at_start;            /* the keys loaded (-i and the defaults), before the server refused any */

static int count_keys(void) {
	int n = 0;
#if DROPBEAR_CLI_PUBKEY_AUTH
	m_list_elem *e;
	for (e = cli_opts.privkeys ? cli_opts.privkeys->first : NULL; e; e = e->next) n++;
#endif
	return n;
}

static void hint(void) {
	const unsigned t = ses.authstate.authtypes;
	const char *user = cli_opts.username ? cli_opts.username : "the user";
	const char *host = cli_opts.remotehost ? cli_opts.remotehost : "the server";
	if (t & AUTH_TYPE_PUBKEY) {
		if (keys_at_start == 0) {
			fprintf(stderr, "ssh: no key to offer %s: there is no /config/ssh/id_ed25519, id_ecdsa or id_rsa.\n"
			                "ssh: make one with `ssh --keygen`, then add the public half it prints to %s's\n"
			                "ssh: ~/.ssh/authorized_keys on %s (`ssh --pubkey` prints it again).\n", host, user, host);
		} else {
			fprintf(stderr, "ssh: %s refused the key%s offered for %s (%d).\n"
			                "ssh: add its public half (`ssh --pubkey [ed25519|ecdsa|rsa]` prints it) to %s's\n"
			                "ssh: ~/.ssh/authorized_keys on %s.\n",
			        host, keys_at_start == 1 ? "" : "s", user, keys_at_start, user, host);
		}
		if (!(t & (AUTH_TYPE_PASSWORD | AUTH_TYPE_INTERACT)))
			fprintf(stderr, "ssh: (%s offers no password login: a key is the only way in)\n", host);
	} else if (!(t & (AUTH_TYPE_PASSWORD | AUTH_TYPE_INTERACT))) {
		fprintf(stderr, "ssh: %s offers no way to log in that this client has "
		                "(publickey, password, keyboard-interactive).\n", host);
	}
	if ((t & (AUTH_TYPE_PASSWORD | AUTH_TYPE_INTERACT)) && !cli_opts.password_authentication)
		fprintf(stderr, "ssh: %s offers a password login too: not asked for "
		                "(-o BatchMode=yes or PasswordAuthentication=no).\n", host);
}

int hv_cli_auth_try(void) {
	if (!started) {
		started = 1;
		keys_at_start = count_keys();
	}
	if (cli_auth_try() == DROPBEAR_SUCCESS) return DROPBEAR_SUCCESS;
	hint();
	return DROPBEAR_FAILURE;
}
