// ZapretTV: minimal DNS-over-TCP client (A records) for the byedpi engine.
// Based on the resolver implemented for the earlier tpws build of ZapretTV.
#include "zapret_dns.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define ZDT_TIMEOUT_MS 4000
#define ZDT_MAX_ANSWERS 8

static long long zdt_now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int zdt_wait(int fd, short events, long long deadline)
{
    for (;;) {
        long long left = deadline - zdt_now_ms();
        if (left <= 0) return 0;
        struct pollfd pfd = { .fd = fd, .events = events };
        int r = poll(&pfd, 1, (int)left);
        if (r < 0) { if (errno == EINTR) continue; return -1; }
        if (r == 0) return 0;
        if (pfd.revents & (POLLERR | POLLNVAL)) return -1;
        if (pfd.revents & events) return 1;
    }
}

static bool zdt_send_all(int fd, const uint8_t *buf, size_t len, long long deadline)
{
    size_t off = 0;
    while (off < len) {
        ssize_t r = send(fd, buf + off, len - off, MSG_NOSIGNAL);
        if (r > 0) { off += (size_t)r; continue; }
        if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            if (zdt_wait(fd, POLLOUT, deadline) <= 0) return false;
            continue;
        }
        if (r < 0 && errno == EINTR) continue;
        return false;
    }
    return true;
}

static bool zdt_recv_all(int fd, uint8_t *buf, size_t len, long long deadline)
{
    size_t off = 0;
    while (off < len) {
        ssize_t r = recv(fd, buf + off, len - off, 0);
        if (r > 0) { off += (size_t)r; continue; }
        if (r == 0) return false;
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            if (zdt_wait(fd, POLLIN, deadline) <= 0) return false;
            continue;
        }
        if (errno == EINTR) continue;
        return false;
    }
    return true;
}

static int zdt_build_query(const char *dom, uint16_t id, uint8_t *buf, size_t bufsz)
{
    size_t n = 12;
    const char *p = dom;

    if (bufsz < 64) return -1;
    memset(buf, 0, 12);
    buf[0] = (uint8_t)(id >> 8);
    buf[1] = (uint8_t)(id & 0xFF);
    buf[2] = 0x01; // RD
    buf[5] = 0x01; // QDCOUNT = 1

    while (*p) {
        const char *dot = strchr(p, '.');
        size_t len = dot ? (size_t)(dot - p) : strlen(p);
        if (len == 0) {
            if (!dot) break;
            p = dot + 1;
            continue;
        }
        if (len > 63 || n + 1 + len + 5 > bufsz) return -1;
        buf[n++] = (uint8_t)len;
        memcpy(buf + n, p, len);
        n += len;
        if (!dot) break;
        p = dot + 1;
    }
    if (n + 5 > bufsz) return -1;
    buf[n++] = 0;
    buf[n++] = 0; buf[n++] = 1; // QTYPE A
    buf[n++] = 0; buf[n++] = 1; // QCLASS IN
    return (int)n;
}

static int zdt_skip_name(const uint8_t *buf, size_t len, size_t off)
{
    int guard = 0;
    while (off < len && guard++ < 128) {
        uint8_t l = buf[off];
        if (l == 0) return (int)(off + 1);
        if ((l & 0xC0) == 0xC0) {
            if (off + 2 > len) return -1;
            return (int)(off + 2);
        }
        if (l & 0xC0) return -1;
        off += 1 + l;
        if (off > len) return -1;
    }
    return -1;
}

static int zdt_parse_a(const uint8_t *buf, size_t len, uint16_t id, struct in_addr *out, int maxout)
{
    if (len < 12) return -1;
    if ((((uint16_t)buf[0] << 8) | buf[1]) != id) return -1;
    if ((buf[2] & 0x80) == 0) return -1;
    if ((buf[3] & 0x0F) != 0) return -1;
    int qd = ((int)buf[4] << 8) | buf[5];
    int an = ((int)buf[6] << 8) | buf[7];
    size_t off = 12;
    for (int i = 0; i < qd; i++) {
        int r = zdt_skip_name(buf, len, off);
        if (r < 0) return -1;
        off = (size_t)r + 4;
        if (off > len) return -1;
    }
    int found = 0;
    for (int i = 0; i < an && found < maxout; i++) {
        int r = zdt_skip_name(buf, len, off);
        if (r < 0) return -1;
        off = (size_t)r;
        if (off + 10 > len) return -1;
        uint16_t type = ((uint16_t)buf[off] << 8) | buf[off + 1];
        uint16_t cls = ((uint16_t)buf[off + 2] << 8) | buf[off + 3];
        uint16_t rdlen = ((uint16_t)buf[off + 8] << 8) | buf[off + 9];
        off += 10;
        if (off + rdlen > len) return -1;
        if (type == 1 && cls == 1 && rdlen == 4) {
            memcpy(&out[found], buf + off, 4);
            found++;
        }
        off += rdlen;
    }
    return found;
}

static int zdt_query_server(const char *ip, uint16_t port, const char *dom, uint16_t id,
                            struct in_addr *out, int maxout)
{
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    if (inet_pton(AF_INET, ip, &sa.sin_addr) != 1) { close(fd); return -1; }

    long long deadline = zdt_now_ms() + ZDT_TIMEOUT_MS;
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) fcntl(fd, F_SETFL, flags | O_NONBLOCK);

    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        if (errno != EINPROGRESS) { close(fd); return -1; }
        if (zdt_wait(fd, POLLOUT, deadline) <= 0) { close(fd); return -1; }
        int soerr = 0; socklen_t sl = sizeof(soerr);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &sl) < 0 || soerr != 0) { close(fd); return -1; }
    }

    uint8_t q[512];
    int qn = zdt_build_query(dom, id, q, sizeof(q));
    if (qn <= 0) { close(fd); return -1; }

    uint8_t msg[514];
    msg[0] = (uint8_t)(qn >> 8);
    msg[1] = (uint8_t)(qn & 0xFF);
    memcpy(msg + 2, q, (size_t)qn);
    if (!zdt_send_all(fd, msg, (size_t)qn + 2, deadline)) { close(fd); return -1; }

    uint8_t lh[2];
    if (!zdt_recv_all(fd, lh, 2, deadline)) { close(fd); return -1; }
    size_t rlen = ((size_t)lh[0] << 8) | lh[1];
    if (rlen < 12 || rlen > 4096) { close(fd); return -1; }
    uint8_t resp[4096];
    if (!zdt_recv_all(fd, resp, rlen, deadline)) { close(fd); return -1; }
    close(fd);

    return zdt_parse_a(resp, rlen, id, out, maxout);
}

int zapret_dns_resolve_a(const char *host, struct in_addr *out, int maxout)
{
    static const char *servers[] = { "1.1.1.1", "8.8.8.8" };
    static unsigned int qid = 0;

    if (maxout > ZDT_MAX_ANSWERS) maxout = ZDT_MAX_ANSWERS;
    uint16_t id = (uint16_t)((getpid() * 251 + ++qid * 7919) & 0xFFFF);

    for (size_t i = 0; i < sizeof(servers) / sizeof(servers[0]); i++) {
        int n = zdt_query_server(servers[i], 53, host, id, out, maxout);
        if (n > 0) return n;
    }
    return 0;
}

// ZapretTV: TSPU blackholes TCP SYN to a rotating subset of Google IPs.
// Instead of failing on the first (random) address, try all of them in parallel
// and hand the first reachable one to the connection machinery.
int zapret_pick_reachable(const struct in_addr *ips, int count, uint16_t port, int timeout_ms)
{
    if (count <= 0) return -1;
    if (count > ZDT_MAX_ANSWERS) count = ZDT_MAX_ANSWERS;

    int fds[ZDT_MAX_ANSWERS];
    int active = 0;
    int result = -1;
    long long deadline = zdt_now_ms() + (timeout_ms > 0 ? timeout_ms : 1200);

    for (int i = 0; i < count; i++) fds[i] = -1;

    for (int i = 0; i < count; i++) {
        int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd < 0) continue;
        int flags = fcntl(fd, F_GETFL, 0);
        if (flags >= 0) fcntl(fd, F_SETFL, flags | O_NONBLOCK);

        struct sockaddr_in sa;
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_port = htons(port);
        sa.sin_addr = ips[i];

        int r = connect(fd, (struct sockaddr *)&sa, sizeof(sa));
        if (r == 0) {
            close(fd);
            result = i;
            goto done;
        }
        if (r < 0 && errno != EINPROGRESS) {
            close(fd);
            continue;
        }
        fds[i] = fd;
        active++;
    }

    while (active > 0) {
        long long left = deadline - zdt_now_ms();
        if (left <= 0) break;
        struct pollfd pfds[ZDT_MAX_ANSWERS];
        int map[ZDT_MAX_ANSWERS];
        int n = 0;
        for (int i = 0; i < count; i++) {
            if (fds[i] >= 0) {
                pfds[n].fd = fds[i];
                pfds[n].events = POLLOUT;
                pfds[n].revents = 0;
                map[n] = i;
                n++;
            }
        }
        int r = poll(pfds, (nfds_t)n, (int)left);
        if (r < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (r == 0) break;
        for (int k = 0; k < n; k++) {
            if (pfds[k].revents & (POLLOUT | POLLERR | POLLHUP)) {
                int err = 0;
                socklen_t sl = sizeof(err);
                if (getsockopt(pfds[k].fd, SOL_SOCKET, SO_ERROR, &err, &sl) == 0 && err == 0) {
                    result = map[k];
                    goto done;
                }
                close(pfds[k].fd);
                fds[map[k]] = -1;
                active--;
            }
        }
    }

done:
    for (int i = 0; i < count; i++) {
        if (fds[i] >= 0) close(fds[i]);
    }
    return result;
}
