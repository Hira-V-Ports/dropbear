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
// The key used is /config/ssh/id_ed25519 (Dropbear's format) unless -i names another.
#include "libu.hpp"
#include "../posix/hv_posix.hpp"
extern "C" {
#include <string.h>
}

using namespace u;

HIRAV_STACK(65536);
HIRAV_HEAP(4194304);
HIRAV_THREADS(1, 8192);                                       // stdin's reader (posix.cpp)

extern "C" {
int cli_main(int argc, char** argv);
int dropbearkey_main(int argc, char** argv);
int mkdir(const char* path, unsigned mode);
}

namespace {

constexpr u32 kArgs = 32;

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

int umain(const Args& args) {
    if (args.has(ustr("--keygen"))) return keys(args, true);
    if (args.has(ustr("--pubkey"))) return keys(args, false);
    hv::stdio_start(false);
    static char a0[] = "ssh";
    char* argv[kArgs + 1];
    int argc = 0;
    argv[argc++] = a0;
    for (u32 i = 1; i < args.count() && argc < int(kArgs); ++i) if (char* s = arg(args, i)) argv[argc++] = s;
    argv[argc] = nullptr;
    if (argc == 1) {
        Line().s("usage: ssh [-p PORT] [-i KEY] [-l USER] [-y] [USER@]HOST [COMMAND]").out();
        Line().s("       ssh --keygen [ed25519|ecdsa|rsa]   this machine's key, /config/ssh/id_TYPE").out();
        Line().s("       ssh --pubkey [ed25519|ecdsa|rsa]   its public half, for the far end's authorized_keys").out();
        return 2;
    }
    return cli_main(argc, argv);
}
