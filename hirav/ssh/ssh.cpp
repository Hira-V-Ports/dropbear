// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// hirav/ssh/ssh.cpp -- ssh.app (`ssh`): Dropbear's SSH client (dbclient) on Hira-V,
// from Navigator's shell or Shell.app.
//
//   ssh [OPTIONS] [USER@]HOST [COMMAND]   Dropbear's dbclient options (-p PORT, -i KEY,
//                                         -l USER, -y, -o BatchMode=yes, ...)
//   ssh --keygen [ed25519|ecdsa|rsa]      make this machine's key, /config/ssh/id_TYPE,
//                                         and print its public half for the far end's
//                                         authorized_keys
//   ssh --pubkey [ed25519|ecdsa|rsa]      print it again
//
// The terminal stays this end's: the session runs in line mode (no pty asked for), a
// line typed goes to the far end when Enter ends it. Known hosts are kept in
// /config/ssh/known_hosts; an unknown host's key is shown and asked about (y/n).
//
// Logging in: the keys first -- /config/ssh/id_ed25519, id_ecdsa and id_rsa, whichever
// there are (Dropbear's format), and any -i names -- then keyboard-interactive and
// password if the far end offers them, asked for at a prompt the terminal does not
// show (getpass, below: "echo off" on the terminal's control channel). When nothing is
// left to try the client says what is missing (hirav/ssh/auth_hint.c): no key, or a
// key the far end did not take, and where its public half must go.
#include "libu.hpp"
#include "stdio.hpp"
#include "../posix/hv_posix.hpp"
extern "C" {
#include <string.h>
}

using namespace u;

HIRAV_STACK(65536);
HIRAV_HEAP(4194304);
HIRAV_THREADS(2, 8192);                                       // stdin's reader (posix.cpp); the control channel's (getpass)

extern "C" {
int cli_main(int argc, char** argv);
int dropbearkey_main(int argc, char** argv);
int mkdir(const char* path, unsigned mode);
}

namespace {

constexpr u32 kArgs = 32;

// ---- a password asked for ------------------------------------------------------------------------------------
// The terminal's control channel (u::stdio::request, docs/Stream-Graph.md §8.4), asked for the first time a password
// is: "echo off" while it is typed, "echo on" after. Once it is linked, Ctrl+C comes as its "interrupt" (a second
// would stop the program): read here, it ends ssh.app at the first, as before.
i32 g_ctl = -2;                                               // -2: not asked yet; < 0: refused (a pipe, the wire)

void control_reader(u32) {
    char b[64]; u32 n = 0;
    for (;;) {
        const i32 r = u::read(g_ctl, b + n, sizeof b - n);
        if (r <= 0) return;
        n += u32(r);
        for (u32 i = 0; i < n; ++i) {
            if (b[i] != '\n') continue;
            if (i == 9 && !memcmp(b, "interrupt", 9)) { Line().s("^C").out(); u::exit(130); }
            memmove(b, b + i + 1, n - i - 1);
            n -= i + 1; i = u32(-1);
        }
        if (n == sizeof b) n = 0;                             // a line too long to be one of ours
    }
}

void control(const char* m) {
    if (g_ctl == -2) {
        g_ctl = u::stdio::request("control");
        if (g_ctl >= 0 && u::thread_spawn(&control_reader, 0, 8192) < 0) {}   // (no reader: Ctrl+C twice)
    }
    if (g_ctl >= 0) u::write(g_ctl, m, u32(::strlen(m)));
}

// (/config/... is the system volume's: /sd/config/... on the Tang, as posix.cpp's stat() has it)
bool exists(const char* p) {
    char b[160];
    if (!strncmp(p, "/config/", 8) && u::sys_path(b, sizeof b, p)) p = b;
    usys::Stat st{};
    return u::stat(ustr(p), &st) >= 0;
}

// args[i] as a C string of the heap's, for Dropbear's argv (which it keeps).
char* arg(const Args& args, u32 i) {
    const ustr a = args[i];
    const u32 n = u32(a.size_bytes());
    char* s = static_cast<char*>(::malloc(n + 1));
    if (!s) return nullptr;
    a.copy_to(s, n + 1);
    s[n] = 0;
    return s;
}

int keys(const Args& args, bool make) {
    static char a0[] = "dropbearkey", at[] = "-t", af[] = "-f", ay[] = "-y";
    char type[16] = "ed25519";
    if (args.count() > 2) { args[2].copy_to(type, sizeof type); type[sizeof type - 1] = 0; }
    if (strcmp(type, "ed25519") && strcmp(type, "ecdsa") && strcmp(type, "rsa")) {
        Line().s("ssh: a key is ed25519, ecdsa or rsa").out();
        return 2;
    }
    static char path[64];
    Line l; l.s("/config/ssh/id_").s(type); l.b[l.n] = 0;
    memcpy(path, l.b, l.n + 1);
    mkdir("/config/ssh", 0700);
    if (make && exists(path)) {                               // sshd.app makes id_ed25519 at the first boot
        Line().s("ssh: ").s(path).s(" is there already (never made again); its public half, for a far end's authorized_keys:").out();
        make = false;
    }
    char* argv[8];
    int argc = 0;
    argv[argc++] = a0;
    if (make) { argv[argc++] = at; argv[argc++] = type; }
    else argv[argc++] = ay;
    argv[argc++] = af; argv[argc++] = path;
    argv[argc] = nullptr;
    return dropbearkey_main(argc, argv);
}

}  // namespace

// Dropbear's password and keyboard-interactive prompts (cli-auth.c): PROMPT shown, a line read from stdin, the terminal
// asked not to show it. Null at the end of input (Ctrl+D): Dropbear says "Interrupted." and ends.
extern "C" char* getpass(const char* prompt) {
    static char pw[256];
    control("echo off\n");
    if (g_ctl < 0) Line().s("ssh: (this terminal shows what is typed)").out();
    u::write(1, prompt, u32(::strlen(prompt)));
    hv::Fd* in = hv::get(0);
    u32 n = 0;
    bool end = false;
    for (;;) {
        char c;
        const long r = in ? in->read(&c, 1) : 0;
        if (r == 0) { end = true; break; }
        if (r < 0) { u::sleep_ms(10); continue; }             // nothing yet
        if (c == '\n') break;
        if (c != '\r' && n + 1 < sizeof pw) pw[n++] = c;
    }
    pw[n] = 0;
    control("echo on\n");
    if (end && !n) return nullptr;
    return pw;
}

int umain(const Args& args) {
    if (args.has(ustr("--keygen"))) return keys(args, true);
    if (args.has(ustr("--pubkey"))) return keys(args, false);
    hv::stdio_start(false);
    static char a0[] = "ssh";
    char* argv[kArgs + 1];
    int argc = 0;
    argv[argc++] = a0;
    // the default keys besides id_ed25519 (which Dropbear loads itself): before the user's options and the host
    static char ai[] = "-i", ecdsa[] = "/config/ssh/id_ecdsa", rsa[] = "/config/ssh/id_rsa";
    const bool any = args.count() > 1;
    if (any && exists(ecdsa)) { argv[argc++] = ai; argv[argc++] = ecdsa; }
    if (any && exists(rsa)) { argv[argc++] = ai; argv[argc++] = rsa; }
    const int defaults = argc - 1;
    for (u32 i = 1; i < args.count() && argc < int(kArgs); ++i) if (char* s = arg(args, i)) argv[argc++] = s;
    argv[argc] = nullptr;
    if (argc == 1 + defaults) {
        Line().s("usage: ssh [-p PORT] [-i KEY] [-l USER] [-y] [USER@]HOST [COMMAND]").out();
        Line().s("       logs in with /config/ssh/id_ed25519, id_ecdsa, id_rsa (or -i KEY), else a password if offered").out();
        Line().s("       ssh --keygen [ed25519|ecdsa|rsa]   this machine's key, /config/ssh/id_TYPE").out();
        Line().s("       ssh --pubkey [ed25519|ecdsa|rsa]   its public half, for the far end's authorized_keys").out();
        return 2;
    }
    return cli_main(argc, argv);
}
