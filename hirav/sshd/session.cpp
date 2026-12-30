// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// hirav/sshd/session.cpp -- an SSH session's program (hv_session.h): Shell.app, held
// until its cio bundle is linked to a node of this process's own (`sshN`, kind ssh:
// stdin out, stdout and stderr in, control duplex), as Telnetd does. The node is
// polled, never waited on: Dropbear's select() asks the three descriptors whether
// they are ready, and each look moves what it can.
#include "libu.hpp"
#include "stdio.hpp"
#include "../posix/hv_posix.hpp"
#include "hv_session.h"
extern "C" {
#include <errno.h>
#include <string.h>
}

using namespace u;

// the shell to start, app.cfg's `shell =` (sshd.cpp sets it); empty: Shell.app in SYS_DIR's order of programs
// (DIR_APPS: /net/apps/, then /local/disks/sys/apps/)
char g_shell[128];

namespace {

enum Pin : u32 { kStdin = 0, kStdout = 1, kStderr = 2, kControl = 3, kPins = 4 };

// A byte queue (what the far end typed, edited, for the program; what the program said, for the far end).
class Bytes {
public:
    ~Bytes() { ::free(b_); }
    u32 size() const { return n_ - at_; }
    const u8* data() const { return b_ + at_; }
    void take(u32 k) { at_ += k; if (at_ == n_) at_ = n_ = 0; }
    bool put(const void* p, u32 k) {
        if (n_ + k > cap_) {
            if (at_) { memmove(b_, b_ + at_, n_ - at_); n_ -= at_; at_ = 0; }
            if (n_ + k > cap_) {
                const u32 c = (n_ + k) * 2 < 4096 ? 4096 : (n_ + k) * 2;
                if (c > kMax) return false;
                u8* nb = static_cast<u8*>(::realloc(b_, c));
                if (!nb) return false;
                b_ = nb; cap_ = c;
            }
        }
        memcpy(b_ + n_, p, k);
        n_ += k;
        return true;
    }
    bool put(const char* s) { return put(s, u32(::strlen(s))); }
private:
    static constexpr u32 kMax = 1u << 20;
    u8* b_ = nullptr;
    u32 cap_ = 0, n_ = 0, at_ = 0;
};

class Session;

// One of the three descriptors Dropbear sees; the session lives while any of them (or the channel) does.
class End final : public hv::Fd {
public:
    End(Session* s, u32 pin) : s_(s), pin_(pin) {}
    ~End() override;
    long read(void* b, size_t n) override;
    long write(const void* b, size_t n) override;
    bool readable() override;
    bool writable() override;
private:
    Session* s_;
    u32 pin_;
};

class Session {
public:
    bool pty = false;

    void size(u32 cols, u32 rows) {
        cols_ = cols ? cols : 80; rows_ = rows ? rows : 24;
        if (control_) say_size();
    }

    int start(const char* cmd, int fds[3], const char** why) {
        static const u::stdio::Node::Pin kPinList[kPins] = {
            { "stdin", usys::STDIO_PIN_OUT, false }, { "stdout", usys::STDIO_PIN_IN, true },
            { "stderr", usys::STDIO_PIN_IN, true }, { "control", usys::STDIO_PIN_DUPLEX, false, usys::STDIO_CONTROL },
        };
        static const u8 kBundle[3] = { kStdin, kStdout, kStderr };
        static u32 serial = 0;
        for (u32 k = 0; k < 64 && node_.handle() <= 0; ++k) {
            Line l; l.s("ssh").d(++serial);
            u32 i = 0; for (; i < l.n && i + 1 < sizeof name_; ++i) name_[i] = l.b[i];
            name_[i] = 0;
            if (node_.open(name_, "ssh", kPinList, kPins, kBundle, usys::kNoWindow) != -usys::ERR_EXIST) break;
        }
        if (node_.handle() <= 0) { *why = "no stream-graph node for the session"; return -1; }
        ustr sh;
        char found[u::kDirPath];
        usys::Stat st{};
        if (g_shell[0] && u::stat(ustr(g_shell), &st) == 0) sh = ustr(g_shell);
        else if (u::find(usys::DIR_APPS, 0, "Shell.app", found, sizeof found)) sh = ustr(found);
        if (!sh.size_bytes()) { *why = "no Shell.app (app.cfg's shell, nor in the system's programs' folders)"; return -1; }
        ustr args[2];
        u32 nargs = 0;
        if (cmd) { args[0] = ustr("-c"); args[1] = ustr(cmd); nargs = 2; }
        u::stdio::hold_children(true);
        pid_ = u::spawn(sh, nargs ? args : nullptr, nargs);
        u::stdio::hold_children(false);
        if (pid_ < 0) { *why = "Shell.app not started"; return -1; }
        char shn[16] = {};
        u::stdio::node_name(u32(pid_), shn);
        char a[48], b[48];
        pin_name(a, shn, "stdout"); u::graph_ctl(usys::GRAPH_CTL_UNLINK, a);
        pin_name(a, shn, "stderr"); u::graph_ctl(usys::GRAPH_CTL_UNLINK, a);
        pin_name(a, shn, "cio");
        pin_name(b, name_, "cio");
        const i32 r = u::graph_ctl(usys::GRAPH_CTL_LINK, a, b);
        u::stdio::release(pid_);
        if (r < 0) { u::kill(pid_); u::Exit e; u::wait(pid_, &e); pid_ = -1; *why = "the shell could not be linked"; return -1; }
        fds[0] = install(kStdin);
        fds[1] = install(kStdout);
        fds[2] = pty ? -1 : install(kStderr);
        if (fds[0] < 0 || fds[1] < 0 || (!pty && fds[2] < 0)) { *why = "no descriptors left"; return -1; }
        return 0;
    }

    void interrupt() { if (control_) say("interrupt"); }

    bool ended(int& code) {
        poll();
        if (!exited_) return false;
        code = code_;
        return true;
    }

    // The channel is done with it: the program ended if it still runs.
    void release_channel() {
        channel_ = false;
        if (pid_ > 0 && !exited_) { u::kill(pid_); u::Exit e; u::wait(pid_, &e); exited_ = true; }
        maybe_free();
    }
    void release_end() { --ends_; maybe_free(); }

    // ---- the descriptors' ----
    // From the far end, for the program (stdin).
    long to_program(const void* p, size_t n) {
        poll();
        if (exited_ || in_ended_) return set_errno(EPIPE);
        if (typed_.size() > 65536) return set_errno(EAGAIN);
        const u8* c = static_cast<const u8*>(p);
        if (!pty) typed_.put(c, u32(n));
        else for (size_t i = 0; i < n; ++i) edit(c[i]);
        pump();
        return long(n);
    }
    bool program_writable() { poll(); return exited_ || in_ended_ || typed_.size() <= 65536; }
    void stdin_closed() { end_pending_ = true; pump(); }
    // From the program, for the far end (stdout, or stderr without a pty).
    long from_program(u32 pin, void* p, size_t n) {
        poll();
        Bytes& q = pin == kStderr ? err_ : out_;
        if (q.size()) {
            const u32 k = q.size() < n ? q.size() : u32(n);
            memcpy(p, q.data(), k);
            q.take(k);
            return long(k);
        }
        if (exited_ && drained_) return 0;
        return set_errno(EAGAIN);
    }
    bool program_readable(u32 pin) {
        poll();
        return (pin == kStderr ? err_ : out_).size() || (exited_ && drained_);
    }

private:
    static long set_errno(int e) { errno = e; return -1; }
    static void pin_name(char* o, const char* node, const char* pin) {
        u32 k = 0;
        for (const char* c = node; *c && k < 40; ++c) o[k++] = *c;
        o[k++] = '.';
        for (const char* c = pin; *c && k < 47; ++c) o[k++] = *c;
        o[k] = 0;
    }
    int install(u32 pin) {
        End* e = new End(this, pin);
        if (!e) return -1;
        const int fd = hv::install(e);
        if (fd >= 0) ++ends_;
        return fd;
    }
    void maybe_free() { if (!channel_ && ends_ == 0) delete this; }

    void say(const char* m) {
        char b[64]; u32 n = 0;
        for (; m[n] && n + 1 < sizeof b; ++n) b[n] = m[n];
        b[n++] = '\n';
        node_.write(kControl, b, n);
    }
    void say_size() { Line l; l.s("size ").d(cols_).c(' ').d(rows_); l.b[l.n] = 0; say(l.b); }

    // What the program said, its links, its life: as far as each goes now.
    void poll() {
        if (node_.handle() <= 0 || pid_ <= 0) return;
        node_.drain([&](u32 pin, u32, const u8* p, u32 n) {
            if (pin != kStdout && pin != kStderr) return;
            Bytes& q = (pin == kStderr && !pty) ? err_ : out_;
            if (!pty) { q.put(p, n); return; }
            for (u32 i = 0; i < n; ++i) {                    // a terminal: each '\n' a "\r\n"
                if (p[i] == '\n' && last_out_ != '\r') q.put("\r\n", 2);
                else q.put(&p[i], 1);
                last_out_ = p[i];
            }
        });
        node_.arm();
        u32 c[usys::kStdioPins] = {};
        if (node_.links(c) == 0) {
            if (c[kControl] && !control_) { control_ = true; say_size(); }
            control_ = c[kControl] > 0;
        }
        pump();
        if (!exited_) {
            char n[16];
            if (u::stdio::node_name(u32(pid_), n) < 0) {      // gone: its code, and what it said last
                u::Exit e;
                code_ = u::wait(pid_, &e) == 0 ? (e.killed ? 128 + int(e.cause & 63) : int(e.code)) : 0;
                exited_ = true;
                drain_after_ = 3;
            }
        } else if (!drained_) {
            // A few more looks for what was still on its way when it ended.
            if (drain_after_ == 0) drained_ = true; else --drain_after_;
        }
    }

    // Typed bytes into the program's stdin, as the ring takes them; then a pending end.
    void pump() {
        while (typed_.size()) {
            const u32 w = node_.write(kStdin, typed_.data(), typed_.size());
            if (!w) return;
            typed_.take(w);
        }
        if (end_pending_ && node_.end(kStdin)) { end_pending_ = false; in_ended_ = true; }
    }

    // The far end is a terminal and this is its line discipline: a line goes to the program when Enter ends it.
    void echo(const char* s, u32 n) { out_.put(s, n); }
    void edit(u8 c) {
        if (esc_) {                                          // an escape sequence (arrows, function keys): dropped
            if (esc_ == 1) esc_ = (c == '[' || c == 'O') ? 2 : 0;
            else if (c >= 0x40 && c <= 0x7e) esc_ = 0;
            return;
        }
        if (c == '\n' && last_in_ == '\r') { last_in_ = c; return; }   // CR LF, CR NUL: one Enter
        if (c == 0 && last_in_ == '\r') { last_in_ = c; return; }
        last_in_ = c;
        switch (c) {
        case '\r': case '\n':
            echo("\r\n", 2);
            line_[line_n_++] = '\n';
            typed_.put(line_, line_n_);
            line_n_ = 0;
            return;
        case 0x7f: case 0x08:                                // Backspace: the last character (UTF-8: all its bytes)
            if (!line_n_) return;
            while (line_n_ > 1 && (u8(line_[line_n_ - 1]) & 0xC0u) == 0x80u) --line_n_;
            --line_n_;
            echo("\b \b", 3);
            return;
        case 0x15:                                           // Ctrl+U: the whole line
            while (line_n_) { if ((u8(line_[line_n_ - 1]) & 0xC0u) != 0x80u) echo("\b \b", 3); --line_n_; }
            return;
        case 0x03:                                           // Ctrl+C
            echo("^C\r\n", 4);
            line_n_ = 0;
            interrupt();
            return;
        case 0x04:                                           // Ctrl+D: the end of input, on an empty line
            if (!line_n_) stdin_closed();
            return;
        case 0x1b: esc_ = 1; return;
        default:
            if (c < 0x20 && c != '\t') return;
            if (line_n_ + 2 >= sizeof line_) return;
            line_[line_n_++] = char(c);
            echo(reinterpret_cast<const char*>(&c), 1);
        }
    }

    u::stdio::Node node_;
    char name_[16] = {};
    i32 pid_ = -1;
    int code_ = 0;
    bool exited_ = false, drained_ = false, control_ = false, channel_ = true;
    bool end_pending_ = false, in_ended_ = false;
    u32 drain_after_ = 0;
    u32 ends_ = 0;
    u32 cols_ = 80, rows_ = 24;
    Bytes typed_, out_, err_;
    char line_[1024];
    u32 line_n_ = 0;
    u8 last_in_ = 0, last_out_ = 0, esc_ = 0;
};

End::~End() {
    if (pin_ == kStdin) s_->stdin_closed();
    s_->release_end();
}
long End::read(void* b, size_t n) { return pin_ == kStdin ? hv::Fd::fail_badf() : s_->from_program(pin_, b, n); }
long End::write(const void* b, size_t n) { return pin_ == kStdin ? s_->to_program(b, n) : hv::Fd::fail_badf(); }
bool End::readable() { return pin_ != kStdin && s_->program_readable(pin_); }
bool End::writable() { return pin_ == kStdin && s_->program_writable(); }

}  // namespace

extern "C" {

struct hv_session { Session* s; };

struct hv_session* hv_session_new(void) {
    hv_session* h = new hv_session;
    if (!h) return nullptr;
    h->s = new Session();
    if (!h->s) { delete h; return nullptr; }
    return h;
}
void hv_session_pty(struct hv_session* h, unsigned cols, unsigned rows) { h->s->pty = true; h->s->size(cols, rows); }
void hv_session_size(struct hv_session* h, unsigned cols, unsigned rows) { h->s->size(cols, rows); }
int hv_session_start(struct hv_session* h, const char* cmd, int fds[3], const char** why) { return h->s->start(cmd, fds, why); }
void hv_session_interrupt(struct hv_session* h) { h->s->interrupt(); }
int hv_session_ended(struct hv_session* h, int* code) { int c = 0; const bool e = h->s->ended(c); if (e) *code = c; return e; }
void hv_session_free(struct hv_session* h) { if (!h) return; h->s->release_channel(); delete h; }

}  // extern "C"
