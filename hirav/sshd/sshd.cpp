// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// hirav/sshd/sshd.cpp -- sshd.app: Dropbear's SSH server on Hira-V (SSH-Server.app until 2026-12).
//
// A system service (in /local/disks/sys/system, started from system[.base].cfg's `start =`), and
// the program each connection runs. Two ways it starts:
//
//   sshd [--on]   the service. At EVERY start, before it looks at `server` (firstboot.hpp):
//                   - what SSH-Server.app left in /config/SSH-Server/ moved to /config/sshd/, once;
//                   - whatever is missing in /config/ssh/ made, from the kernel's random numbers:
//                     the host keys (ed25519, ecdsa P-256, rsa 2048), the system's own key
//                     id_ed25519 + id_ed25519.pub, a commented, empty authorized_keys. A file that
//                     is there is never made again. RSA last, after a pause (kRsaPause): on the
//                     Tang it takes seconds of the one hart, and the desktop is starting then.
//                 Then it reads /config/sshd/app.cfg (over app.base.cfg): off (the default) it ends
//                 (after the RSA key, if that was still to make); on (or --on), a stream-graph
//                 listener:
//                   graph new tcp-listen ssh port=22 from=private run=THIS,-i
//                 and the kernel's from then on.
//   sshd --stop   the listener deleted (connections already in go on)
//   sshd -i       one connection, on stdin and stdout (what the listener's `run`
//                 starts, linked to the connection: inetd's way). Dropbear's
//                 server: public keys only, from /config/ssh/authorized_keys, and
//                 only the user name app.cfg's `user` gives (hira-v): any other is
//                 refused, the console told who and from where.
//
// Each session channel's shell is Shell.app, linked to a stream-graph node of this
// process's own (session.cpp). Logging: `log = FILE` in app.cfg appends each line there;
// without it a connection logs nothing (its stdout and stderr are the connection's).
// `subsystem sftp` is served in the session's own process (sftp.cpp) unless app.cfg says sftp = off.
#include "libu.hpp"
#include "ucfg.hpp"
#include "firstboot.hpp"

extern char g_shell[128];                                       // session.cpp: the shell a session starts
#include "../posix/hv_posix.hpp"
#include "hv_sftp.h"
extern "C" {
#include <string.h>
}

using namespace u;

HIRAV_STACK(65536);
HIRAV_HEAP(4194304);
HIRAV_THREADS(1, 8192);                                       // stdin's reader (posix.cpp)

extern "C" {
int hirav_sshd_session(int argc, char** argv);
int hirav_sshd_hostkey(const char* path, const char* kind);
int hirav_sshd_userkey(const char* path);
}

namespace {

// The pause before the RSA host key is made, when it is still to make: the desktop and the other services start in
// these seconds, and RSA keeps the Tang's one hart busy for many (docs/SSH.md §1). The listener does not wait for
// it: a session offers the ed25519 and ECDSA host keys meanwhile.
constexpr u32 kRsaPause = 20000;                              // ms

// ---- logging -------------------------------------------------------------------------------------------------------------
i32 g_log_fd = -1;
void log_to_console(const char* p, u32 n) { u::write(usys::FD_STDOUT, p, n); }
void log_to_file(const char* p, u32 n) {
    if (g_log_fd < 0) return;
    usys::TimeInfo ti{};
    u::time_get(&ti);
    Line l; l.s("[").d(i64(ti.set ? ti.utc : ti.uptime_s)).s("] ");
    u::write(g_log_fd, l.b, l.n);
    u::write(g_log_fd, p, n);
}

// A session's stdout and stderr are the connection's. For a line the console must have (a user refused), stderr is
// linked to the console instead, the first time: Dropbear writes nothing of the protocol there (posix.cpp sends a
// duplex stderr to the log).
void console_line(Line& l) {
    static int state = 0;                                     // 0 not tried; 1 linked; -1 could not be
    if (!state) {
        state = -1;
        char me[24] = {};
        const i32 n = u::stdio_ctl(usys::STDIO_NAME, 0, uintptr_t(me));
        if (n > 0 && n < 16) {
            Line spec; spec.s(me).s(".stderr"); spec.b[spec.n] = 0;
            u::graph_ctl(usys::GRAPH_CTL_UNLINK, spec.b);
            if (u::graph_ctl(usys::GRAPH_CTL_LINK, spec.b, "console.in") == 0) state = 1;
        }
    }
    l.b[l.n] = '\n';
    log_to_file(l.b, l.n + 1);
    if (state > 0) l.out(usys::FD_STDERR);
}

// ---- the user rule (a session) ------------------------------------------------------------------------------------------
char g_user[33] = "hira-v";
bool user_check(const char* name) {
    if (sshd::user_ok(g_user, name)) return true;
    char shown[33];                                           // the name as the client sent it: printable, cut short
    u32 k = 0;
    for (const char* c = name ? name : ""; *c && k + 1 < sizeof shown; ++c) shown[k++] = (*c > ' ' && *c < 127) ? *c : '?';
    shown[k] = 0;
    Line l;
    l.s("sshd: refused the user ").s(k ? shown : "(none)").s(" from ");
    u32 ip = 0; u16 port = 0;
    hv::Fd* in = hv::get(0);
    if (in && in->peer(ip, port) && ip) { char a[16]; a[u::format_ip(ip, a)] = 0; l.s(a).s(":").d(port); }
    else l.s("(the peer is not known)");
    l.s(" -- only ").s(g_user).s(" logs in (/config/sshd/app.cfg's user)");
    console_line(l);
    return false;
}

// ---- the keys (the service) -------------------------------------------------------------------------------------------
int make_key(const char* path, const char* kind, const char* name) {
    const u64 t0 = hv::now_ms();
    const int r = sshd::same(kind, "user") ? hirav_sshd_userkey(path) : hirav_sshd_hostkey(path, kind);
    const u64 ms = hv::now_ms() - t0;
    if (r > 0) Line().s("sshd: made the ").s(name).s(", ").s(path).s(" (").d(i64(ms)).s(" ms)").out();
    else if (r < 0) Line().s("sshd: could not make the ").s(name).s(", ").s(path).out();
    return r;
}

// ---- the service --------------------------------------------------------------------------------------------------------
int listen(const Args& args, const ucfg::Cfg& cfg) {
    char v[64];
    u32 port = 22;
    if (cfg.get("port", v, sizeof v)) { u32 p = 0; for (const char* c = v; *c >= '0' && *c <= '9'; ++c) p = p * 10 + u32(*c - '0'); if (p && p <= 0xffff) port = p; }
    char from[40] = "private";
    cfg.get("from", from, sizeof from);

    // The listener, its `run` this program with -i.
    const ustr self = args[0];
    char run[40];
    {
        u32 n = u32(self.copy_to(run, sizeof run - 4));
        run[n] = 0;
        if (n == 0 || n + 3 >= sizeof run - 1) { Line().s("sshd: my path is too long for a listener's run= (39 bytes)").out(); return 1; }
        run[n++] = ','; run[n++] = '-'; run[n++] = 'i'; run[n] = 0;
    }
    Line l;
    l.s("ssh port=").d(port).s(" from=").s(from).s(" run=").s(run);
    l.b[l.n] = 0;
    const i32 r = u::graph_ctl(usys::GRAPH_CTL_NEW, "tcp-listen", l.b);
    constexpr i32 kExists = -i32(usys::GRAPH_ERR_BASE + 2), kInUse = -i32(usys::GRAPH_ERR_BASE + 18);   // graph::Error
    if (r == kExists) {
        // There already: made by an earlier start, or by a saved graph -- which may name SSH-Server.app, gone since the
        // rename. Its run= is made this program's.
        u::graph_ctl(usys::GRAPH_CTL_SET, "ssh.run", run);
        Line().s("sshd: the listener `ssh` is there already").out();
        return 0;
    }
    if (r < 0) {
        Line().s("sshd: no listener on port ").d(port).s(r == kInUse ? ": the port is taken" : "").s(" (error ").d(r).s(")").out();
        return 1;
    }
    Line().s("sshd: listening on port ").d(port).s(", from ").s(from).s("; keys from /config/ssh/authorized_keys").out();
    return 0;
}

int service(const Args& args) {
    if (args.has(ustr("--stop"))) {
        const i32 r = u::graph_ctl(usys::GRAPH_CTL_DELETE, "ssh");
        Line().s("sshd: ").s(r < 0 ? "no listener to stop" : "the listener `ssh` deleted").out();
        return r < 0 ? 1 : 0;
    }
    // SSH-Server.app's settings first: load_cfg would make a fresh, all-commented app.cfg here before them.
    const sshd::Moved m = sshd::migrate();
    if (m.ran) {
        Line l;
        l.s("sshd: moved /config/SSH-Server/ to /config/sshd/ (SSH-Server.app is sshd.app now): ").d(m.files + m.replaced).s(" moved");
        if (m.replaced) l.s(" (").d(m.replaced).s(" over an all-commented file)");
        if (m.beside) l.s(", ").d(m.beside).s(" beside a file of the new name (NAME.SSH-Server)");
        if (m.failed) l.s(", ").d(m.failed).s(" COULD NOT BE MOVED (left in /config/SSH-Server/)");
        l.out();
    }
    const ucfg::Cfg cfg = ucfg::load_cfg(args);
    char v[16];
    const bool on = args.has(ustr("--on")) || (cfg.get("server", v, sizeof v) && (sshd::same(v, "on") || sshd::same(v, "yes")));

    // The keys, server on or off: the quick ones now, RSA after the listener and a pause.
    const sshd::Made k = sshd::keys(&make_key, false);
    if (k.authorized) Line().s("sshd: wrote /config/ssh/authorized_keys (empty: put the public keys allowed in there)").out();
    const int rc = on ? listen(args, cfg) : 0;
    if (sshd::rsa_missing()) {
        u::sleep_ms(kRsaPause);
        sshd::keys(&make_key, true);
    }
    return rc;
}

// ---- one connection --------------------------------------------------------------------------------------------------------
int session(const Args& args) {
    const ucfg::Cfg cfg = ucfg::load_cfg(args);
    char v[96];
    if (cfg.get("log", v, sizeof v) && v[0]) {
        char path[u::kDirPath];
        const bool rel = v[0] != '/';
        if (rel || !strncmp(v, "/config/", 8)) hv::config_path(rel ? "/config/sshd/" : v, path, sizeof path);
        else { strncpy(path, v, sizeof path - 1); path[sizeof path - 1] = 0; }
        if (rel) strncat(path, v, sizeof path - ::strlen(path) - 1);
        g_log_fd = u::open(ustr(path), usys::OPEN_WRONLY | usys::OPEN_CREAT | usys::OPEN_APPEND);
    }
    if (cfg.get("sftp", v, sizeof v) && (sshd::same(v, "off") || sshd::same(v, "no"))) hv_sftp_enabled = 0;
    if (cfg.get("shell", v, sizeof v) && v[0]) { strncpy(g_shell, v, sizeof g_shell - 1); g_shell[sizeof g_shell - 1] = 0; }
    if (cfg.get("user", v, sizeof v) && v[0]) { strncpy(g_user, v, sizeof g_user - 1); g_user[sizeof g_user - 1] = 0; }
    hv::set_log(&log_to_file);
    hv::set_users(&user_check);
    hv::stdio_start(true);

    static char a0[] = "dropbear", ai[] = "-i", as[] = "-s", ar[] = "-r", aD[] = "-D", dir[] = "/config/ssh";
    static char k0[] = "/config/ssh/ssh_host_ed25519_key", k1[] = "/config/ssh/ssh_host_ecdsa_key", k2[] = "/config/ssh/ssh_host_rsa_key";
    char* argv[16];
    int argc = 0;
    argv[argc++] = a0; argv[argc++] = ai; argv[argc++] = as;
    for (char* k : { k0, k1, k2 }) {
        char p[u::kDirPath];
        usys::Stat st{};
        if (hv::config_path(k, p, sizeof p) && u::stat(ustr(p), &st) == 0) { argv[argc++] = ar; argv[argc++] = k; }
    }
    argv[argc++] = aD; argv[argc++] = dir;
    argv[argc] = nullptr;
    return hirav_sshd_session(argc, argv);
}

}  // namespace

int umain(const Args& args) {
    if (args.has(ustr("-i"))) return session(args);
    hv::set_log(&log_to_console);
    return service(args);
}
