// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// hirav/posix/hv_config.hpp -- where the port's "/config/..." paths are: the system's config folder, as Hira-V's
// directory call names it (SYS_DIR, docs/Directories.md §9), never a volume written here.
//
//   /config/ssh/ssh_host_*   the host keys: this machine's   DIR_CONFIG | DIR_SYSTEM | DIR_MACHINE
//   /config/ssh[/...]        the user's keys, authorized_keys, known_hosts (getpwnam's home)   DIR_CONFIG | DIR_USER
//   /config[/...]            anything else (sshd's settings folders), as ucfg has its own   DIR_CONFIG
//
// Each the folder to write (DIR_WRITE). Today all three are one folder, /local/disks/sys/config/ (or /net/config/ on
// a machine with no system volume), so every key is found where earlier releases put it; once users exist the
// scopes split it with no change here. On libu's calls only (a host test drives it: emu/hosttests/ssh).
#pragma once
#include "libu.hpp"

namespace hv {

inline bool starts(const char* s, const char* p) { while (*p && *s == *p) { ++s; ++p; } return !*p; }

// The path for `p`, "/config" or "/config/REST", into out: false if p is not one, if there is no config folder, or
// if it does not fit (out is then empty).
inline bool config_path(const char* p, char* out, u::u32 cap) {
    if (cap) out[0] = 0;
    if (!starts(p, "/config") || (p[7] != 0 && p[7] != '/')) return false;
    const char* rel = p[7] ? p + 8 : "";
    const u::u32 scope = starts(rel, "ssh/ssh_host_") ? usys::DIR_SYSTEM | usys::DIR_MACHINE
                       : starts(rel, "ssh") && (rel[3] == 0 || rel[3] == '/') ? usys::DIR_USER : 0;
    if (u::dir_path(usys::DIR_CONFIG, scope | usys::DIR_WRITE, rel, out, cap)) return true;
    if (cap) out[0] = 0;
    return false;
}

}  // namespace hv
