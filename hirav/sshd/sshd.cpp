// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// hirav/sshd/sshd.cpp -- SSH-Server.app: Dropbear's SSH server on Hira-V.
//
// A system service (in /sd/system, started from system[.base].cfg's `start =`), and
// the program each connection runs. Two ways it starts:
//
//   SSH-Server [--on]   the service: reads /config/SSH-Server/app.cfg (over app.base.cfg);
//                       off (the default) it does nothing unless --on. On, it makes
//                       the host keys the first time (/config/ssh/ssh_host_*_key, from
//                       the kernel's random numbers), then a stream-graph listener:
//                         graph new tcp-listen ssh port=22 from=private run=THIS,-i
//                       and ends: the listener is the kernel's from then on.
//   SSH-Server --stop   the listener deleted (connections already in go on)
//   SSH-Server -i       one connection, on stdin and stdout (what the listener's `run`
//                       starts, linked to the connection: inetd's way). Dropbear's
//                       server: public keys only, from /config/ssh/authorized_keys.
//
// Each session channel's shell is Shell.app, linked to a stream-graph node of this
// process's own (session.cpp). Logging: `log = FILE` in app.cfg appends each line there;
// without it a connection logs nothing (its stdout and stderr are the connection's).
#include "libu.hpp"
#include "ucfg.hpp"

extern char g_shell[128];                                       // session.cpp: the shell a session starts
#include "../posix/hv_posix.hpp"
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
}

namespace {

constexpr const char* kKeyDir = "/config/ssh";
struct HostKey { const char* path; const char* kind; const char* name; };
const HostKey kHostKeys[] = {
    { "/config/ssh/ssh_host_ed25519_key", "ed25519", "ed25519" },
    { "/config/ssh/ssh_host_ecdsa_key", "ecdsa", "ecdsa-sha2-nistp256" },
    { "/config/ssh/ssh_host_rsa_key", "rsa", "rsa (2048 bits)" },
};

// The system volume's path for /config/...
ustr sys(const char* rel) { char b[128]; if (!sys_path(b, sizeof b, rel)) return ustr(rel); return ustr(b); }

bool same(const char* a, const char* b) { while (*a && *a == *b) { ++a; ++b; } return *a == *b; }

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

// ---- the service --------------------------------------------------------------------------------------------------------
int service(const Args& args) {
    const ucfg::Cfg cfg = ucfg::load_cfg(args);
    char v[64];
    if (args.has(ustr("--stop"))) {
        const i32 r = u::graph_ctl(usys::GRAPH_CTL_DELETE, "ssh");
        Line().s("SSH-Server: ").s(r < 0 ? "no listener to stop" : "the listener `ssh` deleted").out();
        return r < 0 ? 1 : 0;
    }
    const bool on = cfg.get("server", v, sizeof v) && (same(v, "on") || same(v, "yes"));
    if (!on && !args.has(ustr("--on"))) return 0;               // off: nothing to do (the default)

    u32 port = 22;
    if (cfg.get("port", v, sizeof v)) { u32 p = 0; for (const char* c = v; *c >= '0' && *c <= '9'; ++c) p = p * 10 + u32(*c - '0'); if (p && p <= 0xffff) port = p; }
    char from[40] = "private";
    cfg.get("from", from, sizeof from);

    // The host keys, the first time: ed25519 and ECDSA at once, RSA (2048 bits) slower.
    u::mkdir(sys(kKeyDir));
    for (const HostKey& k : kHostKeys) {
        const int r = hirav_sshd_hostkey(k.path, k.kind);      // (posix.cpp puts /config on the system volume)
        if (r > 0) Line().s("SSH-Server: made the ").s(k.name).s(" host key, ").s(k.path).out();
        else if (r < 0) Line().s("SSH-Server: could not make the ").s(k.name).s(" host key").out();
    }
    {   // authorized_keys: a file to fill in, if there is none
        char path[96];
        sys_path(path, sizeof path, "/config/ssh/authorized_keys");
        usys::Stat st{};
        if (u::stat(ustr(path), &st) != 0) {
            const i32 fd = u::open(ustr(path), usys::OPEN_WRONLY | usys::OPEN_CREAT | usys::OPEN_EXCL);
            if (fd >= 0) {
                static const char kText[] =
                    "# authorized_keys: the public keys SSH-Server lets in, one a line, as OpenSSH writes them\n"
                    "# (ssh-ed25519 AAAA... comment). Any user name is accepted: the key decides.\n";
                u::write(fd, kText, sizeof kText - 1);
                u::close(fd);
            }
        }
    }

    // The listener, its `run` this program with -i.
    const ustr self = args[0];
    char run[40];
    {
        u32 n = u32(self.copy_to(run, sizeof run - 4));
        run[n] = 0;
        if (n == 0 || n + 3 >= sizeof run - 1) { Line().s("SSH-Server: my path is too long for a listener's run= (39 bytes)").out(); return 1; }
        run[n++] = ','; run[n++] = '-'; run[n++] = 'i'; run[n] = 0;
    }
    Line l;
    l.s("ssh port=").d(port).s(" from=").s(from).s(" run=").s(run);
    l.b[l.n] = 0;
    const i32 r = u::graph_ctl(usys::GRAPH_CTL_NEW, "tcp-listen", l.b);
    constexpr i32 kExists = -i32(usys::GRAPH_ERR_BASE + 2), kInUse = -i32(usys::GRAPH_ERR_BASE + 18);   // graph::Error
    if (r == kExists) { Line().s("SSH-Server: the listener `ssh` is there already").out(); return 0; }
    if (r < 0) {
        Line().s("SSH-Server: no listener on port ").d(port).s(r == kInUse ? ": the port is taken" : "").s(" (error ").d(r).s(")").out();
        return 1;
    }
    Line().s("SSH-Server: listening on port ").d(port).s(", from ").s(from).s("; keys from /config/ssh/authorized_keys").out();
    return 0;
}

// ---- one connection --------------------------------------------------------------------------------------------------------
int session(const Args& args) {
    const ucfg::Cfg cfg = ucfg::load_cfg(args);
    char v[96];
    if (cfg.get("log", v, sizeof v) && v[0]) {
        char path[128];
        const bool rel = v[0] != '/';
        if (rel || !strncmp(v, "/config/", 8)) sys_path(path, sizeof path, rel ? "/config/SSH-Server/" : v);
        else { strncpy(path, v, sizeof path - 1); path[sizeof path - 1] = 0; }
        if (rel) strncat(path, v, sizeof path - ::strlen(path) - 1);
        g_log_fd = u::open(ustr(path), usys::OPEN_WRONLY | usys::OPEN_CREAT | usys::OPEN_APPEND);
    }
    if (cfg.get("shell", v, sizeof v) && v[0]) { strncpy(g_shell, v, sizeof g_shell - 1); g_shell[sizeof g_shell - 1] = 0; }
    hv::set_log(&log_to_file);
    hv::stdio_start(true);

    static char a0[] = "dropbear", ai[] = "-i", as[] = "-s", ar[] = "-r", aD[] = "-D", dir[] = "/config/ssh";
    static char k0[] = "/config/ssh/ssh_host_ed25519_key", k1[] = "/config/ssh/ssh_host_ecdsa_key", k2[] = "/config/ssh/ssh_host_rsa_key";
    char* argv[16];
    int argc = 0;
    argv[argc++] = a0; argv[argc++] = ai; argv[argc++] = as;
    for (char* k : { k0, k1, k2 }) {
        char p[96];
        usys::Stat st{};
        if (sys_path(p, sizeof p, k) && u::stat(ustr(p), &st) == 0) { argv[argc++] = ar; argv[argc++] = k; }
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
