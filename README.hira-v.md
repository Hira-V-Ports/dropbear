# Dropbear in Hira-V

Dropbear is the SSH implementation behind two Hira-V programs: **sshd.app**, an SSH server (a system service, off
until configured), and **ssh.app**, the client (`ssh [user@]host [command]` from a terminal). Hira-V's `docs/SSH.md`
documents both; this file says what the `hirav` branch is.

Command-line bundles in Hira-V are named as the command typed, in lowercase: the server was **SSH-Server.app** until
2026-12-26, and the client SSH.app until 2026-12-22. Hira-V's `sftp.app` and `scp.app` (in the Hira-V tree, not
here) use ssh.app as their transport.

| | |
|---|---|
| Upstream | https://github.com/mkj/dropbear (https://matt.ucc.asn.au/dropbear/dropbear.html) |
| Version | **Dropbear 2026.95** (tag `DROPBEAR_2026.95`); this branch `hirav` on top |
| Licence | upstream's `LICENSE` (MIT for Matt Johnston's code, notices for the rest); Hira-V's own files MPL-2.0 (`LICENSE.txt`) |

## Using it

| | |
|---|---|
| sshd.app | a system service in `/local/disks/sys/system/`, started at every boot by the shipped `system.base.cfg` |
| ssh.app | in `/local/disks/sys/apps/`: `ssh [-p PORT] [-i KEY] [-y] [user@]host [command]`; with no user it logs in as `hira-v` |
| Server settings | `/config/sshd/app.base.cfg` (shipped) and `app.cfg` (yours) |
| Keys | `/config/ssh/`: the host keys, `authorized_keys`, `known_hosts`, the system's own keys (`id_ed25519` and `id_ed25519.pub`, and `id_ecdsa`, `id_rsa` if made) |

`/config` is the system's config folder as Hira-V's directory call (`SYS_DIR`) names it: on a machine with a system
volume that is `/local/disks/sys/config/`, on one without it `/net/config/`. The port asks for every such path
through one helper (`hirav/posix/hv_config.hpp`): the host keys as this machine's, the rest of `ssh/` as the user's,
the server's settings as any program's. Today these are all one folder, where every earlier release put the keys.

**To turn the server on:** put `server = on` in `/config/sshd/app.cfg` and your public key in
`/config/ssh/authorized_keys` (by hand; there is no tool for it yet), then reboot (or start `sshd.app` again). From
another computer, `ssh hira-v@HOST` then logs in. `sshd.app --stop` removes the listener.

| server setting | default | |
|---|---|---|
| `server` | `off` | a remote shell is opt-in |
| `port` | `22` | |
| `from` | `private` | private (RFC 1918), loopback and link-local peers only; `any` to open it |
| `user` | `hira-v` | the one user name that may log in; any other is refused, and the console says who tried and from where |
| `log` | empty | a file each session's log is appended to |
| `sftp` | `on` | serve `subsystem sftp` (sftp, scp, file managers) |
| `shell` | empty | the shell program; empty means the first Shell.app in the system's order of program folders |

**The client:** ssh.app offers the keys it finds in `/config/ssh/` (`id_ed25519`, `id_ecdsa`, `id_rsa`) and any
`-i KEY`, then keyboard-interactive and password if the far end offers them, typed at a prompt the terminal does not
show. `ssh --keygen [ed25519|ecdsa|rsa]` makes a key of a type that is missing and prints its public half (a key that
exists is never replaced); `ssh --pubkey [type]` prints it again. An unknown host is asked about, or accepted with
`-y`; a host whose key changed is refused.

## What works, and what does not

Works:

- key exchange `curve25519-sha256` and `ecdh-sha2-nistp256`; host and user keys `ssh-ed25519`, `ecdsa-sha2-nistp256`,
  `rsa-sha2-256`; ciphers `chacha20-poly1305@openssh.com`, AES-GCM and AES-CTR (128 and 256), MAC `hmac-sha2-256`;
- the server: public-key login for the one user, `authorized_keys` options (`command=` among them), a shell or a
  command with its exit status, pty sessions (line editing done by the server), SFTP;
- the client: public-key, keyboard-interactive and password login, `known_hosts`, a relay mode for sftp.app and
  scp.app;
- the keys are made at the first boot whether or not the server is on, and never made again.

Not built or not supported:

- password or keyboard-interactive login **to** the server (Hira-V has one user and no passwords);
- forwarding of any kind (TCP, agent, X11), subsystems other than `sftp`, `env`, compression;
- anything legacy: SHA-1 key exchange or signatures (`ssh-rsa`), CBC, DSS, 3DES, finite-field Diffie-Hellman,
  P-384 and P-521, `rsa-sha2-512` host keys; upstream has no encrypt-then-MAC (`-etm`) MACs;
- the post-quantum hybrids upstream has (`mlkem768x25519-sha256`, `sntrup761x25519-sha512`): not built yet, their
  lattice code is to be reviewed first.

Known limits: Hira-V has no file permissions yet, so the private keys in `/config/ssh/` can be read by any program on
the machine and by anyone holding its storage; the server is off by default and, when on, takes one user, public keys
only, and private addresses only unless told otherwise. One process serves one connection. The client's message
about a changed host key names upstream's `~/.ssh/known_hosts`; the file is `/config/ssh/known_hosts`.

## What `hirav` changes

Nothing in upstream's files (one is built with a macro: 5). Everything Hira-V needs is in `hirav/`, and Hira-V's build
(its `software/ports/libdropbear.build.cfg`, `sshd.build.cfg` and `SSH.build.cfg`) compiles upstream's `src/` files
with it. The bundled `libtomcrypt/` and `libtommath/` are not built.

1. **Configuration.** `hirav/config.h` (what `./configure` would have found; it does not run for a target with no
   libc), `hirav/localoptions.h` (the algorithms below; no password authentication in the server, the client has
   password and keyboard-interactive; no forwarding, no agent, no X11; upstream's `sftp-server` not used), and
   `hirav/default_options_guard.h` (generated by upstream's `src/ifndef_wrapper.sh`).
2. **Crypto: Hira-V's tls.lib instead of libtomcrypt and libtommath** (`hirav/crypto/`). `tomcrypt.h` and `tommath.h`
   declare the part of the two libraries' API that Dropbear calls, and `ltc_shim.cpp`, `hv_keys.cpp`, `rsa.c`,
   `ecc.c`, `ecdsa.c`, `curve25519.c`, `gcm.c` implement it on tls.lib's `tls::crypto` (Mbed TLS under it) and
   Monocypher. `mp_int` is only a container of big-endian bytes: Dropbear's arithmetic needs (DH groups) are not
   built, and keys are handled whole by tls.lib.

   | SSH algorithm | from |
   |---|---|
   | kex `curve25519-sha256` | Monocypher's X25519 |
   | kex `ecdh-sha2-nistp256` | tls.lib `KeyAgreement` (P-256) |
   | host and user keys `ssh-ed25519` | Monocypher's Ed25519 |
   | `ecdsa-sha2-nistp256` | tls.lib `PrivateKey` / `PublicKey`, ECDSA-SHA-256 |
   | `rsa-sha2-256` | tls.lib, RSASSA-PKCS1-v1_5; keys made by tls.lib (2048 bits) |
   | `chacha20-poly1305@openssh.com` | Monocypher's ChaCha20 (64-bit nonce) and Poly1305, upstream's `chachapoly.c` |
   | `aes128-gcm@openssh.com`, `aes256-gcm@openssh.com` | tls.lib `Aead` (AES-GCM) |
   | `aes128-ctr`, `aes256-ctr` | tls.lib's AES block cipher, CTR here |
   | MAC `hmac-sha2-256` | tls.lib HMAC-SHA-256 |
   | random bytes | the kernel's generator |

3. **POSIX** (`hirav/posix/`, `hirav/include/`): the calls Dropbear makes, on Hira-V's libu: a descriptor table
   (files, the console, the TCP connection of an inetd-style session, pipes, outgoing TCP), `select`, time,
   `getpwnam` (one user, whose home is `/config/ssh`), `syslog` (to the log file), a small stdio. `hv_config.hpp`
   turns each `/config/...` path into the folder the system's directory call names. `fork`, `exec` and ptys are
   absent: sessions are started differently (4).
4. **The server** (`hirav/sshd/`, bundle skeleton `hirav/sshd.app/`): `sshd.cpp` is sshd.app. As the service, at
   every start, it moves what SSH-Server.app left in `/config/SSH-Server/` to `/config/sshd/` (once), makes whatever
   is missing in `/config/ssh/` (`firstboot.hpp`: the ed25519, ECDSA and RSA host keys, RSA last because it is slow
   on a small machine; the system's own `id_ed25519` and `.pub`; an empty `authorized_keys`), and, with
   `server = on`, creates a `tcp-listen` node of Hira-V's stream graph that starts `sshd.app -i` for each
   connection, the connection its standard input and output. As `-i` it runs upstream's session (`svr-main.c`, in
   place of upstream's, does only that). `svr-chansession.c` replaces upstream's: a session channel's shell is
   Shell.app (`Shell.app -c COMMAND` for exec), started by `session.cpp` and linked to the channel through a stdio
   node; a pty request makes this end edit lines. `sftp.cpp` serves `subsystem sftp` with Hira-V's SFTP library
   (lib/sftp) in the session's own process.
5. **The client** (`hirav/ssh/ssh.cpp`, bundle skeleton `hirav/ssh.app/`): ssh.app is upstream's `dbclient`
   (`cli_main`), with `--keygen` and `--pubkey` from upstream's `dropbearkey`; `id_ecdsa` and `id_rsa` offered besides
   upstream's default `id_ed25519`; `getpass()` for the password and keyboard-interactive prompts, the terminal asked
   not to show what is typed; `--relay` for sftp.app and scp.app, whose questions go through their parent.
   `hirav/ssh/auth_hint.c`: upstream's `cli-session.c` is built with `-Dcli_auth_try=hv_cli_auth_try`, so when the
   server has refused everything the client tried, it says what is missing (no key, a key refused and where its
   public half must go, a password not asked for) before upstream's "No auth methods could be used".

## Tested

- **Host tests** (Hira-V's `emu/hosttests/ssh/`): upstream's `dropbear`, `dbclient` and `dropbearkey` built on the
  host with this crypto shim, checked against published test vectors, against each other, and against OpenSSH in
  both directions; the first-boot key making, the user rule and the settings move on a fake volume. Eight deliberate
  faults (mutants) each make the tests fail.
- **Hira-V's emulator** (`emu/tests/ssh.sh`): a system as it ships and one upgraded from SSH-Server.app; OpenSSH logs
  in with every cipher, both key exchanges and each host key type; SFTP and scp; ssh.app out to an OpenSSH server.
- **The K3** (2026-12-22, Hira-V 0.17 and 0.19, the server then named SSH-Server.app): OpenSSH in with each cipher,
  key exchange and host key type, pty and non-pty shells; ssh.app out to OpenSSH, `known_hosts` checked, about
  1.9 MB/s relayed.
- **The Tang** (2026-12-27): sshd.app's SFTP with OpenSSH's `sftp` and `scp`; Hira-V's `scp.app` and `sftp.app` over
  ssh.app to an OpenSSH server.
