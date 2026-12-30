// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// hirav/sshd/firstboot.hpp -- what sshd.app does at every start, BEFORE it reads `server` (sshd.cpp), and the
// user rule its sessions apply. On libu's file calls only, so a host test drives it on a fake volume
// (emu/hosttests/ssh/ssh_firstboot.cpp).
//
//   migrate()   SSH-Server.app became sshd.app (2026-12): what the old name left in /config/SSH-Server/ moved
//               to /config/sshd/, the settings folder of the new name (ucfg's app_name: the bundle's name).
//               Every file but the shipped app.base.cfg (and its .crc), which the update replaced with
//               /config/sshd/app.base.cfg: the user's app.cfg (`server = on`), a log named by a bare name,
//               anything else. A file of that name in /config/sshd/ already is never replaced if it says
//               anything (a setting: a line that is not blank or a comment): the old one then comes in beside
//               it as NAME.SSH-Server, so nothing is lost. One that says nothing -- the all-commented app.cfg
//               load_cfg makes from the base, when sshd.app started before the old folder came back, say -- is
//               replaced by the old one. The old folder is removed once
//               it is empty: the next start finds nothing to do. Run before load_cfg(), which would otherwise
//               make a fresh, all-commented /config/sshd/app.cfg first.
//   keys()      whatever is missing in /config/ssh/ made, whether or not the server is on: the three host keys,
//               the system's own user key id_ed25519 (+ id_ed25519.pub, OpenSSH's public form) and a
//               commented, empty authorized_keys. A file that is there is never made again.
//   user_ok()   the one user name a session accepts (app.cfg's `user`, hira-v as it ships).
#pragma once
#include "libu.hpp"
#include "posix/hv_config.hpp"

namespace sshd {

using u32 = u::u32;
using i32 = u::i32;

inline constexpr const char* kOldDir = "/config/SSH-Server";
inline constexpr const char* kNewDir = "/config/sshd";
inline constexpr const char* kKeyDir = "/config/ssh";
inline constexpr const char* kUser   = "hira-v";             // the user name, when app.cfg names none

inline u32 len(const char* s) { u32 n = 0; while (s[n]) ++n; return n; }
inline bool same(const char* a, const char* b) { while (*a && *a == *b) { ++a; ++b; } return *a == *b; }

// a + b + c ("/config/..."), in the system's config folder (hv::config_path: SYS_DIR's, "/config/x" ->
// "/local/disks/sys/config/x" today); false if there is none or it does not fit
inline bool at(char* out, u32 cap, const char* a, const char* b = "", const char* c = "") {
    char p[160];
    u32 k = 0;
    for (const char* s : { a, b, c }) for (; *s; ++s) { if (k + 1 >= sizeof p) return false; p[k++] = *s; }
    p[k] = 0;
    return hv::config_path(p, out, cap);
}
inline bool exists(const char* path) { usys::Stat st{}; return u::stat(u::ustr(path), &st) == 0; }

// Whether the file at `path` says anything: a line that is not blank and not a comment. A file too big to look
// through, or one that cannot be read, counts as saying something (it is kept).
inline bool says_something(const char* path) {
    char b[4096];
    const i32 fd = u::open(u::ustr(path), usys::OPEN_RDONLY);
    if (fd < 0) return true;
    u32 n = 0;
    for (i32 k; n < sizeof b && (k = u::read(fd, b + n, sizeof b - n)) > 0;) n += u32(k);
    const bool more = n == sizeof b;
    u::close(fd);
    if (more) return true;
    bool start = true, comment = false;
    for (u32 i = 0; i < n; ++i) {
        const char c = b[i];
        if (c == '\n' || c == '\r') { start = true; comment = false; continue; }
        if (comment || c == ' ' || c == '\t') continue;
        if (start && c == '#') { comment = true; continue; }
        return true;
    }
    return false;
}

// ---- the user rule -----------------------------------------------------------------------------------------------------
// `allowed` is app.cfg's user (empty: hira-v). Exactly that name; anything else is refused.
inline bool user_ok(const char* allowed, const char* name) {
    if (!name) return false;
    return same(allowed && allowed[0] ? allowed : kUser, name);
}

// ---- the rename's migration ------------------------------------------------------------------------------------------
struct Moved {
    bool ran = false;                  // the old folder was there
    u32  files = 0;                    // moved in under their own names
    u32  beside = 0;                   // moved in as NAME.SSH-Server (the new folder had that name already)
    u32  replaced = 0;                 // moved in over a file of the new folder's that said nothing
    u32  dropped = 0;                  // the old shipped app.base.cfg (and .crc) deleted
    u32  failed = 0;                   // could not be moved: left where they were
    bool removed = false;              // the old folder gone
};

inline Moved migrate() {
    Moved m;
    char od[128], nd[128];
    if (!at(od, sizeof od, kOldDir) || !at(nd, sizeof nd, kNewDir)) return m;
    usys::Stat st{};
    if (u::stat(u::ustr(od), &st) < 0 || !(st.attr & usys::ATTR_DIR)) return m;
    m.ran = true;
    if (u::stat(u::ustr(nd), &st) < 0) u::mkdir(u::ustr(nd));
    // the names first, then the moves (a folder is not changed under its own listing)
    constexpr u32 kMax = 32;
    char names[kMax][64];
    u32 n = 0;
    {
        const i32 fd = u::open(u::ustr(od), usys::OPEN_RDONLY | usys::OPEN_DIRECTORY);
        if (fd >= 0) {
            u::ustr name;
            while (n < kMax && u::readdir(fd, &st, name) == 1) {
                const u32 k = u32(name.copy_to(names[n], sizeof names[n] - 1));
                names[n][k] = 0;
                if (k && !(names[n][0] == '.' && (k == 1 || (k == 2 && names[n][1] == '.')))) ++n;
            }
            u::close(fd);
        }
    }
    for (u32 i = 0; i < n; ++i) {
        const char* f = names[i];
        char a[200], b[200];
        if (!at(a, sizeof a, kOldDir, "/", f)) { ++m.failed; continue; }
        if (same(f, "app.base.cfg") || same(f, "app.base.cfg.crc")) {       // the old shipped file: replaced already
            if (u::unlink(u::ustr(a)) == 0) ++m.dropped; else ++m.failed;
            continue;
        }
        if (!at(b, sizeof b, kNewDir, "/", f)) { ++m.failed; continue; }
        bool aside = false, over = false;
        if (exists(b) && !says_something(b)) {                              // an all-commented one: nothing lost
            over = u::unlink(u::ustr(b)) == 0;
        }
        if (exists(b)) {                                                    // never over the new name's own
            char g[96];
            u32 k = 0;
            for (const char* s = f; *s && k + 1 < sizeof g; ++s) g[k++] = *s;
            for (const char* s = ".SSH-Server"; *s && k + 1 < sizeof g; ++s) g[k++] = *s;
            g[k] = 0;
            if (!at(b, sizeof b, kNewDir, "/", g) || exists(b)) { ++m.failed; continue; }
            aside = true;
        }
        if (u::rename(u::ustr(a), u::ustr(b)) == 0) { if (aside) ++m.beside; else if (over) ++m.replaced; else ++m.files; }
        else ++m.failed;
    }
    m.removed = u::unlink(u::ustr(od)) == 0;                                // only when nothing is left in it
    return m;
}

// ---- the keys ------------------------------------------------------------------------------------------------------------
struct KeyFile { const char* path; const char* kind; const char* name; };
// In the order they are made: the quick ones first, RSA (2048 bits, seconds on the Tang) last.
inline constexpr KeyFile kKeys[] = {
    { "/config/ssh/ssh_host_ed25519_key", "ed25519", "ed25519 host key" },
    { "/config/ssh/ssh_host_ecdsa_key",   "ecdsa",   "ecdsa-sha2-nistp256 host key" },
    { "/config/ssh/id_ed25519",           "user",    "system's own ed25519 key (id_ed25519, id_ed25519.pub)" },
    { "/config/ssh/ssh_host_rsa_key",     "rsa",     "rsa (2048 bits) host key" },
};
inline constexpr u32 kKeyCount = sizeof kKeys / sizeof kKeys[0];

inline constexpr char kAuthorizedKeys[] =
    "# authorized_keys: the public keys sshd lets in, one a line, as OpenSSH writes them\n"
    "# (ssh-ed25519 AAAA... comment). Only the user hira-v (sshd/app.cfg's user) logs in:\n"
    "#   ssh hira-v@HOST\n"
    "# Keys are added here by hand. Every file in /config/ssh is readable by any program\n"
    "# on this system (no file permissions yet): docs/SSH.md.\n";

struct Made { u32 made = 0, failed = 0; bool authorized = false; };

// Each key missing made by make(path, kind, name) -> 1 made, 0 there already, -1 failed (sshd.cpp: Dropbear's
// generator, on the kernel's random numbers); `rsa` false leaves the RSA host key for later. Then authorized_keys.
template <class Make>
inline Made keys(Make&& make, bool rsa = true) {
    Made r;
    char p[160];
    if (at(p, sizeof p, kKeyDir)) u::mkdir(u::ustr(p));
    for (const KeyFile& k : kKeys) {
        if (!rsa && same(k.kind, "rsa")) continue;
        if (!at(p, sizeof p, k.path)) { ++r.failed; continue; }
        const bool user = same(k.kind, "user");
        char pub[168];
        bool pub_missing = false;
        if (user) {
            u32 n = len(p);
            for (u32 i = 0; i <= n; ++i) pub[i] = p[i];
            for (const char* s = ".pub"; *s && n + 1 < sizeof pub; ++s) pub[n++] = *s;
            pub[n] = 0;
            pub_missing = !exists(pub);
        }
        if (exists(p) && !pub_missing) continue;                            // there: never made again
        const int e = make(k.path, k.kind, k.name);
        if (e > 0) ++r.made;
        else if (e < 0) ++r.failed;
    }
    if (at(p, sizeof p, kKeyDir, "/authorized_keys") && !exists(p)) {
        const i32 fd = u::open(u::ustr(p), usys::OPEN_WRONLY | usys::OPEN_CREAT | usys::OPEN_EXCL);
        if (fd >= 0) {
            r.authorized = u::write(fd, kAuthorizedKeys, sizeof kAuthorizedKeys - 1) == i32(sizeof kAuthorizedKeys - 1);
            u::close(fd);
        }
    }
    return r;
}

// Whether the RSA host key is still to be made.
inline bool rsa_missing() { char p[160]; return at(p, sizeof p, kKeys[kKeyCount - 1].path) && !exists(p); }

}  // namespace sshd
