// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// hirav/posix/posix.cpp -- the POSIX calls Dropbear makes, on Hira-V (libu).
//
//   descriptors   a table of hv::Fd objects (hv_posix.hpp): files (u::open), the
//                 process's stdio (stdin read by a thread, so a read never waits),
//                 in-memory pipes (Dropbear's signal pipe), TCP connections
//                 (u::tcp_connect, the client's), and whatever the glue adds (a
//                 shell's pipes). select() asks each whether it is ready, napping
//                 a millisecond or a few between looks.
//   files         paths as Hira-V's, /config the system's config folder (hv_config.hpp:
//                 SYS_DIR's); the client's ~/.ssh is /config/ssh (HOME is /config).
//                 Every file is the one user's: mode 0600 (0700 a folder), owner 0.
//   users         one, hira-v: its home /config/ssh, its shell Shell.app. The server's
//                 sessions accept that name alone (set_users); the client's default.
//   processes     no fork or exec: the glue starts programs (u::spawn).
//   time          the uptime clock (monotonic) and the time of day (u::time_get).
//   sockets       TCP over IPv4, the client's connect(); getaddrinfo by u::resolve.
#include "libu.hpp"
#include "hv_posix.hpp"
#include "hv_config.hpp"
extern "C" {
#include <errno.h>
#include <fcntl.h>
#include <pwd.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/select.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>
#include <netdb.h>
#include <arpa/inet.h>
#include <termios.h>
#include <sys/ioctl.h>
#include <syslog.h>
#include <dirent.h>
}

using u::u8;
using u::u16;
using u::u32;
using u::u64;
using u::i32;
using u::i64;
using u::ustr;
using u::Line;

namespace {

int g_errno = 0;

long set_errno(int e) { g_errno = e; return -1; }

// Hira-V's error numbers are Linux's; newlib's differ in a few.
int errno_of(i32 r) {
    switch (-r) {
    case usys::ERR_NOSYS: return ENOSYS;
    case usys::ERR_TIMEDOUT: return ETIMEDOUT;
    case usys::ERR_CONNREFUSED: return ECONNREFUSED;
    case usys::ERR_CONNRESET: return ECONNRESET;
    case usys::ERR_NOTCONN: return ENOTCONN;
    case usys::ERR_HOSTUNREACH: return EHOSTUNREACH;
    case usys::ERR_NETDOWN: return ENETDOWN;
    case usys::ERR_ADDRINUSE: return EADDRINUSE;
    case usys::ERR_NOTEMPTY: return ENOTEMPTY;
    case usys::ERR_NAMETOOLONG: return ENAMETOOLONG;
    case usys::ERR_OPNOTSUPP: return EOPNOTSUPP;
    case usys::ERR_AGAIN: return EAGAIN;
    default: return -r > 0 && -r < 35 ? -r : EIO;
    }
}

// Paths: /config/... is the system's config folder (hv_config.hpp: SYS_DIR's, /local/disks/sys/config/... today);
// the client's ~/.ssh (HOME is /config) is /config/ssh. Any other path is Hira-V's as it is. A path that names no
// folder (no config folder at all; too long) is empty, which names nothing. The answer lives in one of four buffers
// in turn, so two at once (rename, copy) are both good.
ustr hv_path(const char* p) {
    if (strncmp(p, "/config", 7) || (p[7] != 0 && p[7] != '/')) return ustr(p);
    static char buf[4][u::kDirPath];
    static u32 next = 0;
    char* out = buf[next++ & 3];
    char in[u::kDirPath];
    const char* rest = p + 7;
    const bool dotssh = !strncmp(rest, "/.ssh", 5) && (rest[5] == 0 || rest[5] == '/');
    if (dotssh) { if (snprintf(in, sizeof in, "/config/ssh%s", rest + 5) >= int(sizeof in)) in[0] = 0; p = in; }
    if (!hv::config_path(p, out, u::kDirPath)) out[0] = 0;
    return ustr(out);
}

// ---- descriptors -----------------------------------------------------------------------------------------------------

constexpr int kFds = 64;
hv::Fd* g_fd[kFds];

class DiskFile final : public hv::Fd {
public:
    explicit DiskFile(i32 h) : h_(h) {}
    ~DiskFile() override { u::close(h_); }
    long read(void* b, size_t n) override { const i32 r = u::read(h_, b, u32(n)); return r < 0 ? set_errno(errno_of(r)) : r; }
    long write(const void* b, size_t n) override { const i32 r = u::write(h_, b, u32(n)); return r < 0 ? set_errno(errno_of(r)) : r; }
    long seek(long off, int whence) override {
        const i64 r = u::lseek(h_, off, u32(whence));
        return r < 0 ? set_errno(errno_of(i32(r))) : long(r);
    }
    long size() override {
        const i64 at = u::lseek(h_, 0, usys::WHENCE_CUR), end = u::lseek(h_, 0, usys::WHENCE_END);
        u::lseek(h_, at, usys::WHENCE_SET);
        return long(end);
    }
private:
    i32 h_;
};

// A ring between one writer and one reader, which may be two threads (no atomics on the A25: plain loads and
// stores of the two counters, each written by one side only, with fences).
struct Ring {
    static constexpr u32 kSize = 16384;
    u8 b[kSize];
    volatile u32 head = 0, tail = 0;                          // head: written so far; tail: read so far
    volatile bool end = false;
    u32 used() const { return head - tail; }
    u32 room() const { return kSize - used(); }
    u32 put(const void* p, u32 n) {
        const u32 k = n < room() ? n : room();
        for (u32 i = 0; i < k; ++i) b[(head + i) % kSize] = static_cast<const u8*>(p)[i];
        __sync_synchronize();
        head = head + k;
        return k;
    }
    u32 get(void* p, u32 n) {
        const u32 k = n < used() ? n : used();
        __sync_synchronize();
        for (u32 i = 0; i < k; ++i) static_cast<u8*>(p)[i] = b[(tail + i) % kSize];
        __sync_synchronize();
        tail = tail + k;
        return k;
    }
};

Ring* g_stdin = nullptr;
bool g_duplex = false;
void (*g_log)(const char*, u32) = nullptr;              // where syslog() and (duplex) stderr go: hv::set_log
bool (*g_users)(const char*) = nullptr;                // the server's user rule (hv::set_users); none: any name
hv::Fd* (*g_tty)() = nullptr;                           // open("/dev/tty"): hv::set_tty

void log_bytes(const char* p, u32 n) {
    if (g_log) g_log(p, n);
    else if (!g_duplex) u::write(usys::FD_STDERR, p, n);
}

void stdin_thread(u32) {
    u8 t[2048];
    for (;;) {
        while (g_stdin->room() < sizeof t) u::sleep_ms(2);
        const i32 r = u::read(0, t, sizeof t);
        if (r <= 0) { __sync_synchronize(); g_stdin->end = true; return; }
        g_stdin->put(t, u32(r));
    }
}

class Console final : public hv::Fd {
public:
    explicit Console(int which) : which_(which) {}
    long read(void* b, size_t n) override {
        if (which_ != 0) return set_errno(EBADF);
        if (!g_stdin) {                                       // no reader thread: a plain (waiting) read
            const i32 r = u::read(0, b, u32(n));
            return r < 0 ? set_errno(errno_of(r)) : r;
        }
        const u32 k = g_stdin->get(b, u32(n));
        if (k) return long(k);
        __sync_synchronize();
        if (g_stdin->end && !g_stdin->used()) return 0;
        return set_errno(EAGAIN);
    }
    long write(const void* b, size_t n) override {
        const int to = which_ == 0 ? (g_duplex ? 1 : -1) : which_;
        if (to < 0) return set_errno(EBADF);
        if (to == 2 && g_duplex) { log_bytes(static_cast<const char*>(b), u32(n)); return long(n); }   // never the far end's
        const i32 r = u::write(to, b, u32(n));
        return r < 0 ? set_errno(errno_of(r)) : long(n);
    }
    bool readable() override { return which_ != 0 || !g_stdin || g_stdin->used() || g_stdin->end; }
    bool peer(uint32_t& ip, uint16_t& port) override { return stdin_peer(ip, port); }
private:
    int which_;
    // The far end of the connection stdin is linked to (a tcp-listen's run= program: sshd -i): the `tcp` node at the
    // other end of the link (STDIO_PEER), its `peer` setting "A.B.C.D:P" (graph_describe). Asked once.
    static bool stdin_peer(uint32_t& ip, uint16_t& port) {
        static int state = 0;                                 // 0 not asked; 1 known; -1 none
        static uint32_t s_ip = 0;
        static uint16_t s_port = 0;
        if (!state) {
            state = -1;
            char pin[52] = {};
            const i32 n = u::stdio_ctl(usys::STDIO_PEER, 0, uintptr_t(pin));
            if (n > 0) {
                pin[n < 48 ? n : 48] = 0;
                if (char* dot = strchr(pin, '.')) *dot = 0;
                usys::GraphParam* ps = new usys::GraphParam[4];
                const i32 k = ps ? u::graph_describe(pin, ps, 4) : -1;
                for (i32 i = 0; i < k && i < 4 && state < 0; ++i) {
                    if (strcmp(ps[i].key, "peer")) continue;
                    u32 v = 0, part = 0, dots = 0, p = 0;
                    const char* c = ps[i].value;
                    for (; *c && *c != ':'; ++c) {
                        if (*c == '.') { v = v << 8 | part; part = 0; ++dots; }
                        else if (*c >= '0' && *c <= '9') part = part * 10 + u32(*c - '0');
                        else break;
                    }
                    if (*c == ':' && dots == 3) {
                        for (++c; *c >= '0' && *c <= '9'; ++c) p = p * 10 + u32(*c - '0');
                        s_ip = v << 8 | part; s_port = uint16_t(p); state = 1;
                    }
                }
                delete[] ps;
            }
        }
        ip = s_ip; port = s_port;
        return state > 0;
    }
};

// One end of an in-memory pipe (Dropbear's signal pipe: written and read by the same thread).
struct PipeBuf { Ring ring; int ends = 2; };
class PipeEnd final : public hv::Fd {
public:
    PipeEnd(PipeBuf* p, bool reader) : p_(p), reader_(reader) {}
    ~PipeEnd() override { if (!reader_) p_->ring.end = true; if (--p_->ends == 0) delete p_; }
    long read(void* b, size_t n) override {
        if (!reader_) return set_errno(EBADF);
        const u32 k = p_->ring.get(b, u32(n));
        if (k) return long(k);
        return p_->ring.end ? 0 : set_errno(EAGAIN);
    }
    long write(const void* b, size_t n) override {
        if (reader_) return set_errno(EBADF);
        const u32 k = p_->ring.put(b, u32(n));
        return k ? long(k) : set_errno(EAGAIN);
    }
    bool readable() override { return !reader_ || p_->ring.used() || p_->ring.end; }
private:
    PipeBuf* p_;
    bool reader_;
};

// A TCP connection of the process's own (the client's): Hira-V's descriptor, with a little read-ahead so that
// readable() can look without losing what it found.
class Tcp final : public hv::Fd {
public:
    Tcp() = default;
    ~Tcp() override { if (fd_ >= 0) u::close(fd_); }
    int connect(u32 ip, u16 port) {
        usys::NetAddr to{}; to.ip = ip; to.port = port;
        const i32 r = u::tcp_connect(to, 15000);
        if (r < 0) return int(set_errno(errno_of(r)));
        fd_ = r; ip_ = ip; port_ = port;
        return 0;
    }
    long read(void* b, size_t n) override {
        if (fd_ < 0) return set_errno(ENOTCONN);
        if (have_ == 0 && !pull()) return end_ ? 0 : err_ ? set_errno(err_) : set_errno(EAGAIN);
        const u32 k = u32(n) < have_ ? u32(n) : have_;
        memcpy(b, buf_ + at_, k);
        at_ += k; have_ -= k;
        return long(k);
    }
    long write(const void* b, size_t n) override {
        if (fd_ < 0) return set_errno(ENOTCONN);
        const i32 r = u::sock_send(fd_, b, u32(n), 30000);
        return r < 0 ? set_errno(errno_of(r)) : long(r);
    }
    bool readable() override { return fd_ < 0 || have_ || end_ || err_ || pull(); }
    bool peer(uint32_t& ip, uint16_t& port) override { ip = ip_; port = port_; return fd_ >= 0; }
    void shutdown_write() override { if (fd_ >= 0) u::sock_shutdown(fd_); }
    bool connected() const { return fd_ >= 0; }
private:
    bool pull() {
        if (have_ || end_ || err_) return have_ != 0;
        const i32 r = u::sock_recv(fd_, buf_, sizeof buf_, 0);
        if (r > 0) { at_ = 0; have_ = u32(r); return true; }
        if (r == 0) end_ = true;
        else if (r != -usys::ERR_TIMEDOUT && r != -usys::ERR_AGAIN) err_ = errno_of(r);
        return false;
    }
    i32 fd_ = -1;
    u32 ip_ = 0;
    u16 port_ = 0;
    u8 buf_[4096];
    u32 at_ = 0, have_ = 0;
    bool end_ = false;
    int err_ = 0;
};

void ensure_console() {
    if (!g_fd[0]) { g_fd[0] = new Console(0); g_fd[1] = new Console(1); g_fd[2] = new Console(2); }
}

hv::Fd* fd_obj(int fd) {
    ensure_console();
    return fd >= 0 && fd < kFds ? g_fd[fd] : nullptr;
}

}  // namespace

namespace hv {

long Fd::fail_badf() { return set_errno(EBADF); }

int install(Fd* f) {
    ensure_console();
    for (int i = 3; i < kFds; ++i) if (!g_fd[i]) { g_fd[i] = f; return i; }
    delete f;
    return int(set_errno(EMFILE));
}
Fd* get(int fd) { return fd_obj(fd); }

void stdio_start(bool duplex) {
    ensure_console();
    g_duplex = duplex;
    if (g_stdin) return;
    g_stdin = new Ring();
    if (!g_stdin || u::thread_spawn(&stdin_thread, 0, 8192) < 0) { delete g_stdin; g_stdin = nullptr; }
}

void set_log(void (*fn)(const char*, uint32_t)) { g_log = fn; }
void set_users(bool (*who)(const char*)) { g_users = who; }
void set_tty(Fd* (*fn)()) { g_tty = fn; }

uint64_t now_ms() {
    const u::Clock c = u::clock();
    return c.per_us ? c.ticks / c.per_us / 1000 : 0;
}

}  // namespace hv

extern "C" {

int* __errno(void) { return &g_errno; }

void hirav_assert_fail(const char* expr, const char* file, int line) {
    Line().s("dropbear: assertion failed: ").s(expr).s(" (").s(file).c(':').d(line).c(')').out();
    u::exit(127);
}
void __assert_func(const char* file, int line, const char*, const char* expr) { hirav_assert_fail(expr, file, line); }

// ---- descriptors --------------------------------------------------------------------------------------------------------

ssize_t read(int fd, void* b, size_t n) { hv::Fd* f = fd_obj(fd); return f ? f->read(b, n) : set_errno(EBADF); }
ssize_t write(int fd, const void* b, size_t n) { hv::Fd* f = fd_obj(fd); return f ? f->write(b, n) : set_errno(EBADF); }
int close(int fd) {
    if (fd < 3 || fd >= kFds || !g_fd[fd]) return fd >= 0 && fd < 3 ? 0 : int(set_errno(EBADF));
    delete g_fd[fd];
    g_fd[fd] = nullptr;
    return 0;
}
off_t lseek(int fd, off_t off, int whence) { hv::Fd* f = fd_obj(fd); return f ? f->seek(long(off), whence) : set_errno(EBADF); }
int fsync(int) { return 0; }
int dup2(int, int) { return int(set_errno(ENOSYS)); }
int dup(int) { return int(set_errno(ENOSYS)); }
int isatty(int) { g_errno = ENOTTY; return 0; }
int gethostname(char* name, size_t len) {                    // dropbearkey's key comment: "user@hira-v"
    static const char kName[] = "hira-v";
    if (!name || len < sizeof kName) return int(set_errno(ENAMETOOLONG));
    memcpy(name, kName, sizeof kName);
    return 0;
}
int fcntl(int fd, int cmd, ...) {
    if (!fd_obj(fd)) return int(set_errno(EBADF));
    return cmd == F_GETFL ? O_RDWR | O_NONBLOCK : 0;         // every descriptor here is non-blocking already
}
int ioctl(int, unsigned long, ...) { return int(set_errno(ENOTTY)); }
int pipe(int fds[2]) {
    PipeBuf* p = new PipeBuf();
    if (!p) return int(set_errno(ENOMEM));
    const int r = hv::install(new PipeEnd(p, true));
    if (r < 0) { delete p; return -1; }
    const int w = hv::install(new PipeEnd(p, false));
    if (w < 0) { close(r); return -1; }
    fds[0] = r; fds[1] = w;
    return 0;
}

int select(int n, fd_set* rs, fd_set* ws, fd_set* es, struct timeval* tv) {
    const u64 start = hv::now_ms();
    const u64 limit = tv ? u64(tv->tv_sec) * 1000 + u64(tv->tv_usec) / 1000 : ~u64(0);
    u32 nap = 1;
    if (n > kFds) n = kFds;
    for (;;) {
        fd_set ro, wo;
        FD_ZERO(&ro); FD_ZERO(&wo);
        int count = 0;
        for (int fd = 0; fd < n; ++fd) {
            hv::Fd* f = fd_obj(fd);
            if (rs && FD_ISSET(fd, rs) && f && f->readable()) { FD_SET(fd, &ro); ++count; }
            if (ws && FD_ISSET(fd, ws) && f && f->writable()) { FD_SET(fd, &wo); ++count; }
        }
        const u64 waited = hv::now_ms() - start;
        if (count || waited >= limit) {
            if (rs) *rs = ro;
            if (ws) *ws = wo;
            if (es) FD_ZERO(es);
            return count;
        }
        u::sleep_ms(nap);
        if (waited > 200 && nap < 8) nap *= 2;               // idle a while: look less often
    }
}

// ---- files -------------------------------------------------------------------------------------------------------------

int open(const char* path, int flags, ...) {
    if (g_tty && !strcmp(path, "/dev/tty")) { if (hv::Fd* t = g_tty()) return hv::install(t); }
    u32 f = 0;
    switch (flags & O_ACCMODE) { case O_WRONLY: f = usys::OPEN_WRONLY; break; case O_RDWR: f = usys::OPEN_RDWR; break; default: f = usys::OPEN_RDONLY; }
    if (flags & O_CREAT) f |= usys::OPEN_CREAT;
    if (flags & O_EXCL) f |= usys::OPEN_EXCL;
    if (flags & O_TRUNC) f |= usys::OPEN_TRUNC;
    if (flags & O_APPEND) f |= usys::OPEN_APPEND;
    const i32 h = u::open(hv_path(path), f);
    if (h < 0) return int(set_errno(errno_of(h)));
    return hv::install(new DiskFile(h));
}

static void fill_stat(const usys::Stat& s, struct stat* st) {
    memset(st, 0, sizeof *st);
    const bool dir = s.attr & usys::ATTR_DIR;
    st->st_mode = dir ? (S_IFDIR | 0700) : (S_IFREG | 0600);
    st->st_size = dir ? 0 : off_t(s.size);
    st->st_nlink = 1;
}
int stat(const char* path, struct stat* st) {
    usys::Stat s{};
    const i32 r = u::stat(hv_path(path), &s);
    if (r < 0) return int(set_errno(errno_of(r)));
    fill_stat(s, st);
    return 0;
}
int lstat(const char* path, struct stat* st) { return stat(path, st); }
int fstat(int fd, struct stat* st) {
    hv::Fd* f = fd_obj(fd);
    if (!f) return int(set_errno(EBADF));
    memset(st, 0, sizeof *st);
    const long n = f->size();
    st->st_mode = n >= 0 ? (S_IFREG | 0600) : (S_IFIFO | 0600);
    st->st_size = n >= 0 ? off_t(n) : 0;
    return 0;
}
int mkdir(const char* path, mode_t) {
    const i32 r = u::mkdir(hv_path(path));
    return r < 0 ? int(set_errno(errno_of(r))) : 0;
}
int unlink(const char* path) {
    const i32 r = u::unlink(hv_path(path));
    return r < 0 ? int(set_errno(errno_of(r))) : 0;
}
int remove(const char* path) { return unlink(path); }
int rename(const char* from, const char* to) {
    const i32 r = u::rename(hv_path(from), hv_path(to));
    return r < 0 ? int(set_errno(errno_of(r))) : 0;
}
// No hard links on FAT: a new name for the file, refused if that name is taken (what gensignkey.c's link() is for).
int link(const char* from, const char* to) {
    struct stat st;
    if (stat(to, &st) == 0) return int(set_errno(EEXIST));
    const i32 h = u::open(hv_path(from), usys::OPEN_RDONLY);
    if (h < 0) return int(set_errno(errno_of(h)));
    const i32 o = u::open(hv_path(to), usys::OPEN_WRONLY | usys::OPEN_CREAT | usys::OPEN_EXCL);
    if (o < 0) { u::close(h); return int(set_errno(errno_of(o))); }
    u8 b[1024];
    i32 r;
    while ((r = u::read(h, b, sizeof b)) > 0) if (u::write(o, b, u32(r)) != r) { r = -usys::ERR_IO; break; }
    u::close(h); u::close(o);
    if (r < 0) { u::unlink(hv_path(to)); return int(set_errno(errno_of(r))); }
    return 0;
}
int chdir(const char*) { return 0; }
int chmod(const char*, mode_t) { return 0; }
int fchmod(int, mode_t) { return 0; }
int chown(const char*, uid_t, gid_t) { return 0; }
int access(const char* path, int) { struct stat st; return stat(path, &st); }
mode_t umask(mode_t) { return 077; }
char* getcwd(char* b, size_t n) { if (n < 2) return nullptr; b[0] = '/'; b[1] = 0; return b; }
DIR* opendir(const char*) { set_errno(ENOSYS); return nullptr; }
struct dirent* readdir(DIR*) { return nullptr; }
int closedir(DIR*) { return 0; }

// ---- users: one ------------------------------------------------------------------------------------------------------
// The system's one user, hira-v: getpwuid's (the client's default user name, a key's comment). The server's sessions
// set a rule (hv::set_users, sshd.cpp: app.cfg's `user` alone): getpwnam() of any other name is null -- Dropbear's
// "nonexistent user", refused whatever the key. With no rule (the client) getpwnam() answers for any name.

static struct passwd g_pw;
static char g_pw_name[64];
// Its shell: Shell.app, the first in SYS_DIR's order of programs (DIR_APPS: /net/apps/, then the system's), found once;
// only a name for Dropbear to compare (svr-auth.c), the session starts its own (sshd/session.cpp).
static char kHome[] = "/config/ssh", kEmpty[] = "", kUser[] = "hira-v";
static char* shell() {
    static char sh[u::kDirPath];
    if (!sh[0] && !u::find(usys::DIR_APPS, 0, "Shell.app", sh, sizeof sh)) strcpy(sh, "Shell.app");
    return sh;
}
static struct passwd* the_user(const char* name) {
    strncpy(g_pw_name, name ? name : kUser, sizeof g_pw_name - 1);
    memset(&g_pw, 0, sizeof g_pw);
    g_pw.pw_name = g_pw_name;
    g_pw.pw_passwd = kEmpty;
    g_pw.pw_dir = kHome;
    g_pw.pw_shell = shell();
    return &g_pw;
}
struct passwd* getpwnam(const char* name) {
    if (g_users && !g_users(name)) { set_errno(ENOENT); return nullptr; }
    return the_user(name);
}
struct passwd* getpwuid(uid_t) { return the_user(kUser); }
static int g_shell_at = 0;
char* getusershell(void) { return g_shell_at++ == 0 ? shell() : nullptr; }
void setusershell(void) { g_shell_at = 0; }
void endusershell(void) { g_shell_at = 0; }
uid_t getuid(void) { return 0; }
uid_t geteuid(void) { return 0; }
gid_t getgid(void) { return 0; }
gid_t getegid(void) { return 0; }
int setuid(uid_t) { return 0; }
int seteuid(uid_t) { return 0; }
int setgid(gid_t) { return 0; }
int setegid(gid_t) { return 0; }
int getgroups(int, gid_t*) { return int(set_errno(ENOSYS)); }   // no users: what a non-multiuser Dropbear checks for
int setgroups(size_t, const gid_t*) { return 0; }
int initgroups(const char*, gid_t) { return 0; }

static const char* g_env_home = "/config";
char* getenv(const char* name) {
    if (!strcmp(name, "HOME")) return const_cast<char*>(g_env_home);
    return nullptr;
}
int setenv(const char*, const char*, int) { return 0; }
int unsetenv(const char*) { return 0; }
int putenv(char*) { return 0; }
char** environ = nullptr;

// ---- processes ---------------------------------------------------------------------------------------------------------

pid_t getpid(void) { return 1; }
pid_t getppid(void) { return 0; }
pid_t setsid(void) { return 1; }
pid_t fork(void) { return set_errno(ENOSYS); }
pid_t vfork(void) { return set_errno(ENOSYS); }
int execv(const char*, char* const[]) { return int(set_errno(ENOSYS)); }
int execve(const char*, char* const[], char* const[]) { return int(set_errno(ENOSYS)); }
pid_t waitpid(pid_t, int*, int) { return set_errno(ECHILD); }
int kill(pid_t, int) { return int(set_errno(ENOSYS)); }
void exit(int code) { u::exit(code); }
void _exit(int code) { u::exit(code); }
void abort(void) { u::exit(134); }
_sig_func_ptr signal(int, _sig_func_ptr) { return SIG_DFL; }
int sigaction(int, const struct sigaction*, struct sigaction* old) { if (old) memset(old, 0, sizeof *old); return 0; }
int sigemptyset(sigset_t* s) { *s = 0; return 0; }
int sigaddset(sigset_t*, int) { return 0; }
int sigprocmask(int, const sigset_t*, sigset_t*) { return 0; }
int getrlimit(int, struct rlimit* r) { r->rlim_cur = r->rlim_max = RLIM_INFINITY; return 0; }
int setrlimit(int, const struct rlimit*) { return 0; }

// ---- time ---------------------------------------------------------------------------------------------------------------

time_t time(time_t* t) {
    usys::TimeInfo ti{};
    u::time_get(&ti);
    const time_t v = ti.set ? time_t(ti.utc) : time_t(ti.uptime_s);
    if (t) *t = v;
    return v;
}
int gettimeofday(struct timeval* tv, void*) {
    tv->tv_sec = time(nullptr);
    tv->tv_usec = 0;
    return 0;
}
int clock_gettime(clockid_t id, struct timespec* ts) {
    if (id == CLOCK_REALTIME) { ts->tv_sec = time(nullptr); ts->tv_nsec = 0; return 0; }
    const u64 ms = hv::now_ms();
    ts->tv_sec = time_t(ms / 1000);
    ts->tv_nsec = long(ms % 1000) * 1000000;
    return 0;
}
int nanosleep(const struct timespec* req, struct timespec* rem) {
    u::sleep_ms(u32(req->tv_sec * 1000 + req->tv_nsec / 1000000));
    if (rem) { rem->tv_sec = 0; rem->tv_nsec = 0; }
    return 0;
}
unsigned sleep(unsigned s) { u::sleep_ms(s * 1000); return 0; }
static struct tm g_tm;
struct tm* gmtime_r(const time_t* t, struct tm* tm) {
    i64 s = i64(*t);
    i64 days = s / 86400; s %= 86400;
    tm->tm_hour = int(s / 3600); tm->tm_min = int(s / 60 % 60); tm->tm_sec = int(s % 60);
    tm->tm_wday = int((days + 4) % 7);
    i64 z = days + 719468, era = z / 146097, doe = z - era * 146097;      // civil from days (H. Hinnant)
    i64 yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365, y = yoe + era * 400;
    i64 doy = doe - (365 * yoe + yoe / 4 - yoe / 100), mp = (5 * doy + 2) / 153;
    i64 d = doy - (153 * mp + 2) / 5 + 1, m = mp < 10 ? mp + 3 : mp - 9;
    tm->tm_year = int(y + (m <= 2) - 1900); tm->tm_mon = int(m - 1); tm->tm_mday = int(d);
    tm->tm_yday = 0; tm->tm_isdst = 0;
    return tm;
}
struct tm* gmtime(const time_t* t) { return gmtime_r(t, &g_tm); }
struct tm* localtime(const time_t* t) { return gmtime_r(t, &g_tm); }
struct tm* localtime_r(const time_t* t, struct tm* tm) { return gmtime_r(t, tm); }
size_t strftime(char* s, size_t max, const char* fmt, const struct tm* tm) {
    static const char* const kMon[] = { "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };
    size_t n = 0;
    for (; *fmt && n + 1 < max; ++fmt) {
        if (*fmt != '%') { s[n++] = *fmt; continue; }
        char t[16];
        switch (*++fmt) {
        case 'b': snprintf(t, sizeof t, "%s", kMon[tm->tm_mon % 12]); break;
        case 'd': snprintf(t, sizeof t, "%02d", tm->tm_mday); break;
        case 'e': snprintf(t, sizeof t, "%2d", tm->tm_mday); break;
        case 'H': snprintf(t, sizeof t, "%02d", tm->tm_hour); break;
        case 'M': snprintf(t, sizeof t, "%02d", tm->tm_min); break;
        case 'S': snprintf(t, sizeof t, "%02d", tm->tm_sec); break;
        case 'Y': snprintf(t, sizeof t, "%d", tm->tm_year + 1900); break;
        case 'm': snprintf(t, sizeof t, "%02d", tm->tm_mon + 1); break;
        case 'T': snprintf(t, sizeof t, "%02d:%02d:%02d", tm->tm_hour, tm->tm_min, tm->tm_sec); break;
        case '%': t[0] = '%'; t[1] = 0; break;
        default: t[0] = 0;
        }
        for (const char* c = t; *c && n + 1 < max; ++c) s[n++] = *c;
    }
    if (max) s[n] = 0;
    return n;
}

// ---- sockets: the client's TCP ------------------------------------------------------------------------------------------

uint16_t htons(uint16_t v) { return uint16_t(v << 8 | v >> 8); }
uint16_t ntohs(uint16_t v) { return htons(v); }
uint32_t htonl(uint32_t v) { return v << 24 | (v & 0xFF00) << 8 | (v >> 8 & 0xFF00) | v >> 24; }
uint32_t ntohl(uint32_t v) { return htonl(v); }

int socket(int domain, int type, int) {
    if (domain != AF_INET || type != SOCK_STREAM) return int(set_errno(EAFNOSUPPORT));
    return hv::install(new Tcp());
}
// Waits for the connection (Dropbear's non-blocking connect then sees it writable at once).
int connect(int fd, const struct sockaddr* a, socklen_t) {
    Tcp* t = static_cast<Tcp*>(fd_obj(fd));
    if (!t || a->sa_family != AF_INET) return int(set_errno(EBADF));
    const sockaddr_in* in = reinterpret_cast<const sockaddr_in*>(a);
    return t->connect(ntohl(in->sin_addr.s_addr), ntohs(in->sin_port));
}
int bind(int, const struct sockaddr*, socklen_t) { return int(set_errno(EOPNOTSUPP)); }
int listen(int, int) { return int(set_errno(EOPNOTSUPP)); }
int accept(int, struct sockaddr*, socklen_t*) { return int(set_errno(EOPNOTSUPP)); }
int shutdown(int fd, int how) {
    hv::Fd* f = fd_obj(fd);
    if (!f) return int(set_errno(EBADF));
    if (how != SHUT_RD) f->shutdown_write();
    return 0;
}
int getsockopt(int fd, int level, int name, void* val, socklen_t* len) {
    if (level == SOL_SOCKET && name == SO_ERROR && *len >= sizeof(int)) { *static_cast<int*>(val) = 0; *len = sizeof(int); return 0; }
    (void)fd;
    return int(set_errno(ENOPROTOOPT));
}
int setsockopt(int, int, int, const void*, socklen_t) { return 0; }
static int addr_of(int fd, struct sockaddr* a, socklen_t* len, bool peer) {
    hv::Fd* f = fd_obj(fd);
    if (!f) return int(set_errno(EBADF));
    uint32_t ip = 0; uint16_t port = 0;
    if (peer) f->peer(ip, port);
    sockaddr_in in{};
    in.sin_family = AF_INET;
    in.sin_port = htons(port);
    in.sin_addr.s_addr = htonl(ip);
    const socklen_t k = *len < sizeof in ? *len : socklen_t(sizeof in);
    memcpy(a, &in, k);
    *len = sizeof in;
    return 0;
}
int getpeername(int fd, struct sockaddr* a, socklen_t* len) { return addr_of(fd, a, len, true); }
int getsockname(int fd, struct sockaddr* a, socklen_t* len) { return addr_of(fd, a, len, false); }
ssize_t send(int fd, const void* b, size_t n, int) { return write(fd, b, n); }
ssize_t recv(int fd, void* b, size_t n, int) { return read(fd, b, n); }

int inet_pton(int af, const char* s, void* dst) {
    if (af != AF_INET) return -1;
    u32 v = 0, part = 0, dots = 0, digits = 0;
    for (; *s; ++s) {
        if (*s == '.') { if (!digits || part > 255 || ++dots > 3) return 0; v = v << 8 | part; part = 0; digits = 0; continue; }
        if (*s < '0' || *s > '9' || ++digits > 3) return 0;
        part = part * 10 + u32(*s - '0');
    }
    if (dots != 3 || !digits || part > 255) return 0;
    v = v << 8 | part;
    in_addr a; a.s_addr = htonl(v);
    memcpy(dst, &a, sizeof a);
    return 1;
}
const char* inet_ntop(int af, const void* src, char* dst, socklen_t size) {
    if (af != AF_INET || size < 16) { set_errno(ENOSPC); return nullptr; }
    in_addr a; memcpy(&a, src, sizeof a);
    dst[u::format_ip(ntohl(a.s_addr), dst)] = 0;
    return dst;
}

struct HvAddrinfo { addrinfo ai; sockaddr_in sin; };
int getaddrinfo(const char* node, const char* service, const struct addrinfo* hints, struct addrinfo** res) {
    if (hints && hints->ai_family != AF_UNSPEC && hints->ai_family != AF_INET) return EAI_FAMILY;
    u32 ip = 0;
    in_addr a{};
    if (!node) ip = (hints && (hints->ai_flags & AI_PASSIVE)) ? 0 : 0x7F000001;
    else if (inet_pton(AF_INET, node, &a) == 1) ip = ntohl(a.s_addr);
    else if (hints && (hints->ai_flags & AI_NUMERICHOST)) return EAI_NONAME;
    else if (u::resolve(node, u32(strlen(node)), ip, 5000) < 0) return EAI_NONAME;
    long port = 0;
    if (service) {
        if (!*service) return EAI_NONAME;
        for (const char* c = service; *c; ++c) {
            if (*c < '0' || *c > '9' || (port = port * 10 + (*c - '0')) > 65535) return EAI_NONAME;
        }
    }
    HvAddrinfo* r = static_cast<HvAddrinfo*>(calloc(1, sizeof(HvAddrinfo)));
    if (!r) return EAI_MEMORY;
    r->sin.sin_family = AF_INET;
    r->sin.sin_port = htons(uint16_t(port));
    r->sin.sin_addr.s_addr = htonl(ip);
    r->ai.ai_family = AF_INET;
    r->ai.ai_socktype = SOCK_STREAM;
    r->ai.ai_protocol = 6;
    r->ai.ai_addrlen = sizeof r->sin;
    r->ai.ai_addr = reinterpret_cast<sockaddr*>(&r->sin);
    *res = &r->ai;
    return 0;
}
void freeaddrinfo(struct addrinfo* res) { free(res); }
const char* gai_strerror(int e) {
    return e == EAI_NONAME ? "no such host" : e == EAI_FAMILY ? "IPv4 only" : e == EAI_MEMORY ? "out of memory" : "lookup failed";
}
int getnameinfo(const struct sockaddr* sa, socklen_t, char* host, socklen_t hostlen, char* serv, socklen_t servlen, int) {
    const sockaddr_in* in = reinterpret_cast<const sockaddr_in*>(sa);
    if (host && hostlen >= 16) host[u::format_ip(ntohl(in->sin_addr.s_addr), host)] = 0;
    if (serv && servlen) snprintf(serv, servlen, "%u", unsigned(ntohs(in->sin_port)));
    return 0;
}

// ---- no terminals ------------------------------------------------------------------------------------------------------

int tcgetattr(int, struct termios*) { return int(set_errno(ENOTTY)); }
int tcsetattr(int, int, const struct termios*) { return int(set_errno(ENOTTY)); }
speed_t cfgetispeed(const struct termios*) { return 0; }
speed_t cfgetospeed(const struct termios*) { return 0; }
int cfsetispeed(struct termios*, speed_t) { return 0; }
int cfsetospeed(struct termios*, speed_t) { return 0; }

// ---- logging: the console -----------------------------------------------------------------------------------------------

void openlog(const char*, int, int) {}
void closelog(void) {}
void syslog(int, const char* fmt, ...) {
    char b[400];
    va_list ap; va_start(ap, fmt);
    int n = vsnprintf(b, sizeof b - 1, fmt, ap);
    va_end(ap);
    if (n < 0) return;
    if (n > int(sizeof b) - 2) n = int(sizeof b) - 2;
    b[n++] = '\n';
    log_bytes(b, u32(n));
}

char* strerror(int e) {
    switch (e) {
    case 0: return const_cast<char*>("no error");
    case ENOENT: return const_cast<char*>("no such file");
    case EACCES: return const_cast<char*>("permission denied");
    case EEXIST: return const_cast<char*>("file exists");
    case EIO: return const_cast<char*>("input/output error");
    case ENOMEM: return const_cast<char*>("out of memory");
    case EAGAIN: return const_cast<char*>("try again");
    case EINVAL: return const_cast<char*>("invalid argument");
    case ENOSYS: return const_cast<char*>("not on Hira-V");
    case ETIMEDOUT: return const_cast<char*>("timed out");
    case ECONNREFUSED: return const_cast<char*>("connection refused");
    case ECONNRESET: return const_cast<char*>("connection reset");
    case EHOSTUNREACH: return const_cast<char*>("host unreachable");
    case ENETDOWN: return const_cast<char*>("network down");
    case EPIPE: return const_cast<char*>("broken pipe");
    case ENOSPC: return const_cast<char*>("no space left");
    default: return const_cast<char*>("error");
    }
}

char* basename(char* p) { char* s = strrchr(p, '/'); return s && s[1] ? s + 1 : p; }
char* dirname(char* p) { char* s = strrchr(p, '/'); if (!s) return const_cast<char*>("."); if (s == p) { p[1] = 0; return p; } *s = 0; return p; }

}  // extern "C"

extern "C" void hirav_sleep_ms(unsigned ms) { u::sleep_ms(ms); }
