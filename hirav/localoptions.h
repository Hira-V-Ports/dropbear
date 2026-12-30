/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 *
 * hirav/localoptions.h -- Dropbear's compile-time options for Hira-V (over
 * src/default_options.h). Modern algorithms only, each one tls.lib or Monocypher
 * provides (hirav/crypto/), nothing legacy: no SHA-1 key exchange or signatures,
 * no CBC, no DSS, no finite-field Diffie-Hellman. In preference order (Dropbear's
 * tables, common-algo.c):
 *
 *   key exchange   curve25519-sha256 (and @libssh.org), ecdh-sha2-nistp256
 *   host keys      ssh-ed25519, ecdsa-sha2-nistp256, rsa-sha2-256
 *   ciphers        chacha20-poly1305@openssh.com, aes128-gcm@openssh.com, aes256-gcm@openssh.com,
 *                  aes128-ctr, aes256-ctr
 *   MAC            hmac-sha2-256 (with aes*-ctr; the AEADs carry their own)
 *
 * The server: Hira-V has no user accounts or passwords, so public keys only. The
 * client (ssh.app) logs in to other machines, most of which offer passwords too:
 * its keys first (/config/ssh/id_ed25519, id_ecdsa, id_rsa), then
 * keyboard-interactive and password, typed at a prompt the terminal does not echo
 * (getpass: hirav/ssh/ssh.cpp). No forwarding (TCP, agent, X11), no compression,
 * no PAM, no utmp, no sftp-server: not yet.
 */
#ifndef HIRAV_DROPBEAR_LOCALOPTIONS_H
#define HIRAV_DROPBEAR_LOCALOPTIONS_H

/* the server: one process a connection, started by the stream graph's tcp-listen (inetd's way) */
#define NON_INETD_MODE 0
#define INETD_MODE 1
#ifndef DROPBEAR_SVR_MULTIUSER      /* one user: common-session.c checks getgroups() says ENOSYS (the Mac's host test sets 1) */
#define DROPBEAR_SVR_MULTIUSER 0
#endif
#define DROPBEAR_SVR_DROP_PRIVS 0
#define DROPBEAR_REEXEC 0
#define DROPBEAR_SMALL_CODE 1

/* features not built */
#define DROPBEAR_X11FWD 0
#define DROPBEAR_CLI_LOCALTCPFWD 0
#define DROPBEAR_CLI_REMOTETCPFWD 0
#define DROPBEAR_SVR_LOCALTCPFWD 0
#define DROPBEAR_SVR_REMOTETCPFWD 0
#define DROPBEAR_SVR_LOCALSTREAMFWD 0
#define DROPBEAR_SVR_REMOTESTREAMFWD 0
#define DROPBEAR_SVR_AGENTFWD 0
#define DROPBEAR_CLI_AGENTFWD 0
#define DROPBEAR_CLI_PROXYCMD 0
#define DROPBEAR_CLI_NETCAT 0
#define DROPBEAR_USER_ALGO_LIST 0
#ifndef DROPBEAR_SFTPSERVER       /* Hira-V serves SFTP itself (hirav/sshd/sftp.cpp); the host test's dropbear runs lib/sftp's server */
#define DROPBEAR_SFTPSERVER 0
#endif
#define DROPBEAR_SVR_PASSWORD_AUTH 0
#define DROPBEAR_SVR_PAM_AUTH 0
#define DROPBEAR_CLI_PASSWORD_AUTH 1     /* and keyboard-interactive with it (sysoptions.h) */
#ifndef DROPBEAR_USE_PASSWORD_ENV   /* the password from $DROPBEAR_PASSWORD: the host tests only (ssh.mk sets 1) */
#define DROPBEAR_USE_PASSWORD_ENV 0
#endif
#define DROPBEAR_SK_KEYS 0
#define DROPBEAR_SVR_PUBKEY_AUTH 1
#define DROPBEAR_SVR_PUBKEY_OPTIONS 1
#define DROPBEAR_CLI_PUBKEY_AUTH 1
#define DO_MOTD 0
#define DO_HOST_LOOKUP 0
#define LOG_COMMANDS 0

/* ciphers */
#define DROPBEAR_AES128 1
#define DROPBEAR_AES256 1
#define DROPBEAR_3DES 0
#define DROPBEAR_CHACHA20POLY1305 1
#define DROPBEAR_ENABLE_CTR_MODE 1
#define DROPBEAR_ENABLE_CBC_MODE 0
#define DROPBEAR_ENABLE_GCM_MODE 1

/* MACs */
#define DROPBEAR_SHA1_HMAC 0
#define DROPBEAR_SHA1_96_HMAC 0
#define DROPBEAR_SHA2_256_HMAC 1
#define DROPBEAR_SHA2_512_HMAC 0

/* host and user keys */
#define DROPBEAR_RSA 1
#define DROPBEAR_RSA_SHA1 0
#define DROPBEAR_DSS 0
#define DROPBEAR_ECDSA 1
#define DROPBEAR_ECC_256 1
#define DROPBEAR_ECC_384 0      /* tls.lib has P-384; not offered yet */
#define DROPBEAR_ECC_521 0      /* tls.lib has no P-521 */
#define DROPBEAR_ED25519 1
#define DROPBEAR_DEFAULT_RSA_SIZE 2048

/* key exchange */
#define DROPBEAR_DH_GROUP14_SHA1 0
#define DROPBEAR_DH_GROUP14_SHA256 0
#define DROPBEAR_DH_GROUP16 0
#define DROPBEAR_DH_GROUP1 0
#define DROPBEAR_DH_GROUP1_CLIENTONLY 0
#define DROPBEAR_CURVE25519 1
#define DROPBEAR_SNTRUP761 0
#define DROPBEAR_MLKEM768 0
#define DROPBEAR_ECDH 1

#define DROPBEAR_CLI_COMPRESSION 0

/* where things are: Hira-V's /config/ssh, the system's config folder as SYS_DIR names it (the client's ~/.ssh is
 * /config/ssh too: hirav/posix/hv_config.hpp) */
#define DSS_PRIV_FILENAME "/config/ssh/ssh_host_dss_key"
#define RSA_PRIV_FILENAME "/config/ssh/ssh_host_rsa_key"
#define ECDSA_PRIV_FILENAME "/config/ssh/ssh_host_ecdsa_key"
#define ED25519_PRIV_FILENAME "/config/ssh/ssh_host_ed25519_key"
#define DROPBEAR_DEFAULT_CLI_AUTHKEY "/config/ssh/id_ed25519"
/* Programs: SYS_DIR's order of them (DIR_APPS), /net first, as Hira-V finds a program by name. Neither is used by
 * this build -- its svr-chansession.c sets no PATH, and scp is apps/SFTP's scp.app -- but upstream's files read them. */
#define DROPBEAR_PATH_SSH_PROGRAM "ssh.app"
#define DEFAULT_PATH "/net/apps:/local/disks/sys/apps"
#define DEFAULT_ROOT_PATH "/net/apps:/local/disks/sys/apps"

#endif /* HIRAV_DROPBEAR_LOCALOPTIONS_H */
