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
//
// --relay (first, and only from sftp.app and scp.app, which run `ssh --relay ... -s HOST sftp` and carry the SFTP
// channel over its stdin and stdout): the terminal is the parent's, so what would be asked on it -- a password, the
// yes/no about a new host key -- is asked through the parent instead, on the control channel the parent's node
// offers: "ask-secret PROMPT" or "ask-line PROMPT" out, "answer TEXT" (or "answer-end") back.
#include "libu.hpp"
#include "stdio.hpp"
#include "../posix/hv_posix.hpp"
#include "../posix/hv_config.hpp"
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
bool g_relay = false;                                         // --relay: questions go to the parent (above)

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
        if (g_ctl >= 0 && !g_relay && u::thread_spawn(&control_reader, 0, 8192) < 0) {}   // (no reader: Ctrl+C twice)
    }
    if (g_ctl >= 0) u::write(g_ctl, m, u32(::strlen(m)));
}

// --relay: a question asked through the parent; its answer into out (false: none, the end of its input).
bool relay_ask(const char* kind, const char* prompt, char* out, u32 cap) {
    if (g_ctl == -2) control("");
    if (g_ctl < 0) return false;
    char m[320];
    u32 n = 0;
    for (const char* c = kind; *c && n < 64; ++c) m[n++] = *c;
    m[n++] = ' ';
    for (const char* c = prompt; *c && n + 2 < sizeof m; ++c) m[n++] = (*c == '\n' || *c == '\r') ? ' ' : *c;
    m[n++] = '\n';
    u::write(g_ctl, m, n);
    char b[320];
    u32 have = 0;
    for (;;) {
        const i32 r = u::read(g_ctl, b + have, sizeof b - 1 - have);
        if (r <= 0) return false;
        have += u32(r);
        for (u32 i = 0; i < have; ++i) {
            if (b[i] != '\n') continue;
            b[i] = 0;
            if (!strncmp(b, "answer ", 7)) { strncpy(out, b + 7, cap - 1); out[cap - 1] = 0; return true; }
            if (!strcmp(b, "answer-end") || !strcmp(b, "answer")) return !strcmp(b, "answer") ? (out[0] = 0, true) : false;
            memmove(b, b + i + 1, have - i - 1);            // (another line: not ours)
            have -= i + 1; i = u32(-1);
        }
        if (have == sizeof b - 1) have = 0;
    }
}

// --relay: /dev/tty (Dropbear's yes/no about a new host key) answered by the parent, a line at a time.
class RelayTty final : public hv::Fd {
public:
    long read(void* b, size_t n) override {
        if (at_ == len_) {
            if (end_ || !relay_ask("ask-line", "", line_, sizeof line_ - 1)) { end_ = true; return 0; }
            len_ = u32(::strlen(line_));
            line_[len_++] = '\n';
            at_ = 0;
        }
        const u32 k = u32(n) < len_ - at_ ? u32(n) : len_ - at_;
        memcpy(b, line_ + at_, k);
        at_ += k;
        return long(k);
    }
private:
    char line_[128];
    u32 at_ = 0, len_ = 0;
    bool end_ = false;
};
hv::Fd* relay_tty() { return new RelayTty(); }

// (/config/... is the system's config folder: hv_config.hpp, as posix.cpp's stat() has it)
bool exists(const char* p) {
    char b[u::kDirPath];
    if (hv::config_path(p, b, sizeof b)) p = b;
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
    if (g_relay) return relay_ask("ask-secret", prompt, pw, sizeof pw) ? pw : nullptr;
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
    u32 first = 1;
    if (args.count() > 1 && args[1] == ustr("--relay")) { g_relay = true; first = 2; hv::set_tty(&relay_tty); }
    hv::stdio_start(false);
    static char a0[] = "ssh";
    char* argv[kArgs + 1];
    int argc = 0;
    argv[argc++] = a0;
    // the default keys besides id_ed25519 (which Dropbear loads itself): before the user's options and the host
    static char ai[] = "-i", ecdsa[] = "/config/ssh/id_ecdsa", rsa[] = "/config/ssh/id_rsa";
    const bool any = args.count() > first;
    if (any && exists(ecdsa)) { argv[argc++] = ai; argv[argc++] = ecdsa; }
    if (any && exists(rsa)) { argv[argc++] = ai; argv[argc++] = rsa; }
    const int defaults = argc - 1;
    for (u32 i = first; i < args.count() && argc < int(kArgs); ++i) if (char* s = arg(args, i)) argv[argc++] = s;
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
