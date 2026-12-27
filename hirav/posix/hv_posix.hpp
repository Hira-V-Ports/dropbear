// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// hirav/posix/hv_posix.hpp -- the descriptors behind Dropbear's read(), write()
// and select() on Hira-V (posix.cpp), for the C++ glue that adds its own (a
// shell's pipes: sshd/session.cpp). Dropbear's loop is select() over
// non-blocking descriptors; here every descriptor is an object that says whether
// it is ready and never blocks a read (-1, EAGAIN, when there is nothing yet).
#pragma once
#include <stddef.h>
#include <stdint.h>

namespace hv {

class Fd {
public:
    virtual ~Fd() = default;
    // > 0 bytes, 0 at the end, or -1 with errno set (EAGAIN: nothing yet)
    virtual long read(void*, size_t) { return fail_badf(); }
    // bytes taken (all of them, or -1 with errno)
    virtual long write(const void*, size_t) { return fail_badf(); }
    virtual bool readable() { return true; }      // a read would not wait (data, the end, or an error)
    virtual bool writable() { return true; }
    virtual long seek(long, int) { return fail_badf(); }
    virtual long size() { return -1; }
    // the far end, for getpeername (an IPv4 address and port, host order); false if none
    virtual bool peer(uint32_t&, uint16_t&) { return false; }
    virtual void shutdown_write() {}
    static long fail_badf();
};

// Give an Fd a descriptor number (the table owns it from here; close() deletes it): the number, or -1.
int install(Fd* f);
// The Fd behind a descriptor, or null.
Fd* get(int fd);

// The process's stdin, read by a thread of its own so a read never waits: start it (the program declares
// HIRAV_THREADS for it). Dropbear's server, run by a tcp-listen, writes its replies on fd 0 too (inetd's
// socket is both ways): `duplex` makes a write to fd 0 go to stdout.
void stdio_start(bool duplex);

// Where syslog() lines (and stderr, in duplex mode) go: fn(bytes, n), each ending in '\n'. None: stderr, or nowhere
// in duplex mode (stderr there is linked to the connection too, and a stray byte would break the protocol).
void set_log(void (*fn)(const char*, uint32_t));

// The server's user rule: who(name) says whether a user of that name exists -- getpwnam() is null for any other, and
// Dropbear refuses it whatever its key (sshd.cpp: app.cfg's `user` alone, the refusal said on the console). With no
// rule (the client) any name is the one user.
void set_users(bool (*who)(const char* name));
// What an open("/dev/tty") gets (Dropbear's yes/no question about a new host key): fn's descriptor object, or the
// usual refusal when fn is null or returns null. ssh.app --relay answers it through its parent (sftp.app, scp.app).
void set_tty(Fd* (*fn)());

// Milliseconds since some moment (a monotonic clock).
uint64_t now_ms();

}  // namespace hv
