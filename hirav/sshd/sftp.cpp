// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// hirav/sshd/sftp.cpp -- `subsystem sftp` (hv_sftp.h): sftp::Server (Hira-V's lib/sftp, docs/SFTP.md) over
// sftp::HiraVFs, in this process -- Dropbear keeps one session a process, so the engine lives as long as the channel.
// Its two ends are posix.cpp descriptors that never block: what the client sends is served as it comes (a whole
// request at a time), and while more than the engine's high-water mark of replies waits for the channel to take them,
// the input end says it is not writable, so Dropbear holds the client's bytes in its window instead.
#include "libu.hpp"
#include "sftp/server.hpp"
#include "sftp/hirav_fs.hpp"
#include "../posix/hv_posix.hpp"
#include "hv_sftp.h"
extern "C" {
#include <errno.h>
}

int hv_sftp_enabled = 1;

using sftp::u32;
using sftp::u64;

namespace {

u64 now_s(void*) { usys::TimeInfo t{}; return u::time_get(&t) >= 0 && t.set ? t.utc : 0; }

class Sftp {
public:
    Sftp() : srv_(fs_, config()) {}
    static sftp::ServerConfig config() {
        sftp::ServerConfig c;
        c.now = now_s;
        usys::TimeInfo t{};
        if (u::time_get(&t) >= 0) c.utc_offset_s = t.offset_s;
        return c;
    }
    int ends = 0;
    bool channel = true, in_closed = false;

    long put(const void* b, size_t n) {
        if (in_closed || srv_.failed()) { errno = EPIPE; return -1; }
        if (!srv_.ready()) { errno = EAGAIN; return -1; }
        srv_.feed(b, u32(n));
        return long(n);
    }
    bool put_ready() { return in_closed || srv_.failed() || srv_.ready(); }
    long get(void* b, size_t n) {
        const u32 have = srv_.out_size();
        if (have) {
            const u32 k = have < n ? have : u32(n);
            memcpy(b, srv_.out(), k);
            srv_.consume(k);
            return long(k);
        }
        if (in_closed || srv_.failed()) return 0;
        errno = EAGAIN;
        return -1;
    }
    bool get_ready() { return srv_.out_size() || in_closed || srv_.failed(); }
    bool ended(int& code) {
        if (!((in_closed || srv_.failed()) && !srv_.out_size())) return false;
        code = srv_.failed() ? 1 : 0;
        return true;
    }
    void release() { if (!channel && ends == 0) delete this; }
    const sftp::ServerStats& stats() const { return srv_.stats(); }
private:
    sftp::HiraVFs fs_;
    sftp::Server srv_;
};

class End final : public hv::Fd {
public:
    End(Sftp* s, bool in) : s_(s), in_(in) { ++s_->ends; }
    ~End() override {
        if (in_) s_->in_closed = true;
        --s_->ends;
        s_->release();
    }
    long read(void* b, size_t n) override { return in_ ? fail_badf() : s_->get(b, n); }
    long write(const void* b, size_t n) override { return in_ ? s_->put(b, n) : fail_badf(); }
    bool readable() override { return !in_ && s_->get_ready(); }
    bool writable() override { return in_ && s_->put_ready(); }
private:
    Sftp* s_;
    bool in_;
};

}  // namespace

extern "C" {

struct hv_sftp { Sftp* s; };

struct hv_sftp* hv_sftp_start(int fds[3]) {
    if (!hv_sftp_enabled) return nullptr;
    Sftp* s = new Sftp();
    if (!s) return nullptr;
    hv_sftp* h = new hv_sftp{ s };
    if (!h) { delete s; return nullptr; }
    fds[0] = hv::install(new End(s, true));
    fds[1] = hv::install(new End(s, false));
    fds[2] = -1;
    if (fds[0] < 0 || fds[1] < 0) { hv_sftp_free(h); return nullptr; }
    return h;
}

int hv_sftp_ended(struct hv_sftp* h, int* code) {
    int c = 0;
    if (!h->s->ended(c)) return 0;
    *code = c;
    return 1;
}

void hv_sftp_free(struct hv_sftp* h) {
    if (!h) return;
    h->s->channel = false;
    h->s->release();
    delete h;
}

}  // extern "C"
