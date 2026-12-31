#define _GNU_SOURCE

#include "resolver.h"
#include "params.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <semaphore.h>
#include <fcntl.h> 
#include <pthread.h>
#include <signal.h>
#include <sys/syscall.h>
#include <errno.h>
#include <unistd.h>

#define SIG_BREAK SIGUSR1

#ifdef ANDROID_APP
// ---------------------------------------------------------------------------
// ZAPRETTV: DNS over TCP client.
// Many ISPs poison UDP/53 answers for blocked domains (and hijack queries sent
// to public resolvers), so getaddrinfo() cannot be used on Android. Instead we
// query public resolvers over TCP/53: 1.1.1.1 and 8.8.8.8 by default.
// The list can be overridden with the "--dns-tcp=ip[:port][,ip[:port]...]"
// argument (extracted by the JNI wrapper into tpws_dns_tcp_servers).
// ---------------------------------------------------------------------------
#include <netinet/in.h>
#include <arpa/inet.h>
#include <poll.h>
#include <time.h>

char tpws_dns_tcp_servers[256] = "";

#define DNS_TCP_TIMEOUT_MS 5000
#define DNS_MAX_ANSWERS 8

static long long dns_now_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int dns_wait_fd(int fd, short events, long long deadline)
{
	for (;;) {
		long long left = deadline - dns_now_ms();
		if (left <= 0) return 0;
		struct pollfd pfd = { .fd = fd, .events = events };
		int r = poll(&pfd, 1, (int)left);
		if (r < 0) { if (errno == EINTR) continue; return -1; }
		if (r == 0) return 0;
		if (pfd.revents & (POLLERR | POLLNVAL)) return -1;
		if (pfd.revents & events) return 1;
	}
}

static bool dns_send_all(int fd, const uint8_t *buf, size_t len, long long deadline)
{
	size_t off = 0;
	while (off < len) {
		ssize_t r = send(fd, buf + off, len - off, MSG_NOSIGNAL);
		if (r > 0) { off += (size_t)r; continue; }
		if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
			if (dns_wait_fd(fd, POLLOUT, deadline) <= 0) return false;
			continue;
		}
		if (r < 0 && errno == EINTR) continue;
		return false;
	}
	return true;
}

static bool dns_recv_all(int fd, uint8_t *buf, size_t len, long long deadline)
{
	size_t off = 0;
	while (off < len) {
		ssize_t r = recv(fd, buf + off, len - off, 0);
		if (r > 0) { off += (size_t)r; continue; }
		if (r == 0) return false;
		if (errno == EAGAIN || errno == EWOULDBLOCK) {
			if (dns_wait_fd(fd, POLLIN, deadline) <= 0) return false;
			continue;
		}
		if (errno == EINTR) continue;
		return false;
	}
	return true;
}

// build a simple IN A query
static int dns_build_query_a(const char *dom, uint16_t id, uint8_t *buf, size_t bufsz)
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
		if (len == 0) { // tolerate double dots / trailing dot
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
	buf[n++] = 0; buf[n++] = 1; // QTYPE = A
	buf[n++] = 0; buf[n++] = 1; // QCLASS = IN
	return (int)n;
}

// skip a (possibly compressed) DNS name, return the next offset or -1
static int dns_skip_name(const uint8_t *buf, size_t len, size_t off)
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

// parse response, collect IPv4 A records
static int dns_parse_response_a(const uint8_t *buf, size_t len, uint16_t id, struct in_addr *out, int maxout)
{
	if (len < 12) return -1;
	if ((((uint16_t)buf[0] << 8) | buf[1]) != id) return -1;
	if ((buf[2] & 0x80) == 0) return -1; // not a response
	if ((buf[3] & 0x0F) != 0) return -1; // RCODE != NOERROR
	int qd = ((int)buf[4] << 8) | buf[5];
	int an = ((int)buf[6] << 8) | buf[7];
	size_t off = 12;
	for (int i = 0; i < qd; i++) {
		int r = dns_skip_name(buf, len, off);
		if (r < 0) return -1;
		off = (size_t)r + 4;
		if (off > len) return -1;
	}
	int found = 0;
	for (int i = 0; i < an && found < maxout; i++) {
		int r = dns_skip_name(buf, len, off);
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

static int dns_query_tcp_server(const char *ip, uint16_t port, const char *dom, uint16_t id, struct in_addr *out, int maxout)
{
	int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (fd < 0) return -1;

	struct sockaddr_in sa;
	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_port = htons(port);
	if (inet_pton(AF_INET, ip, &sa.sin_addr) != 1) { close(fd); return -1; }

	long long deadline = dns_now_ms() + DNS_TCP_TIMEOUT_MS;
	int flags = fcntl(fd, F_GETFL, 0);
	if (flags >= 0) fcntl(fd, F_SETFL, flags | O_NONBLOCK);

	if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
		if (errno != EINPROGRESS) { close(fd); return -1; }
		if (dns_wait_fd(fd, POLLOUT, deadline) <= 0) { close(fd); return -1; }
		int soerr = 0; socklen_t sl = sizeof(soerr);
		if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &sl) < 0 || soerr != 0) { close(fd); return -1; }
	}

	uint8_t q[512];
	int qn = dns_build_query_a(dom, id, q, sizeof(q));
	if (qn <= 0) { close(fd); return -1; }

	uint8_t msg[514];
	msg[0] = (uint8_t)(qn >> 8);
	msg[1] = (uint8_t)(qn & 0xFF);
	memcpy(msg + 2, q, (size_t)qn);
	if (!dns_send_all(fd, msg, (size_t)qn + 2, deadline)) { close(fd); return -1; }

	uint8_t lh[2];
	if (!dns_recv_all(fd, lh, 2, deadline)) { close(fd); return -1; }
	size_t rlen = ((size_t)lh[0] << 8) | lh[1];
	if (rlen < 12 || rlen > 4096) { close(fd); return -1; }
	uint8_t resp[4096];
	if (!dns_recv_all(fd, resp, rlen, deadline)) { close(fd); return -1; }
	close(fd);

	return dns_parse_response_a(resp, rlen, id, out, maxout);
}

static int dns_resolve_tcp(const char *dom, struct sockaddr_in *out)
{
	const char *list = tpws_dns_tcp_servers[0] ? tpws_dns_tcp_servers : "1.1.1.1,8.8.8.8";
	static uint16_t dns_id = 0;
	int found = 0;
	struct in_addr addrs[DNS_MAX_ANSWERS];

	uint16_t id = (uint16_t)((getpid() * 251 + ++dns_id * 7919) & 0xFFFF);

	char servers[256];
	strncpy(servers, list, sizeof(servers) - 1);
	servers[sizeof(servers) - 1] = 0;

	char *save = NULL;
	for (char *tok = strtok_r(servers, ",", &save); tok && !found; tok = strtok_r(NULL, ",", &save)) {
		while (*tok == ' ' || *tok == '\t') tok++;
		char *colon = strchr(tok, ':');
		uint16_t port = 53;
		if (colon) { *colon = 0; int p = atoi(colon + 1); if (p > 0 && p <= 65535) port = (uint16_t)p; }
		found = dns_query_tcp_server(tok, port, dom, id, addrs, DNS_MAX_ANSWERS);
		if (found < 0) found = 0;
	}
	if (!found) return -1;

	memset(out, 0, sizeof(*out));
	out->sin_family = AF_INET;
	out->sin_addr = addrs[0];
	return 0;
}
#endif // ANDROID_APP

#ifdef __APPLE__
	static const char *sem_name="/tpws_resolver";
#endif

TAILQ_HEAD(resolve_tailhead, resolve_item);

typedef struct
{
	int fd_signal_pipe;
	sem_t *sem;
#ifndef __APPLE__
	sem_t _sem;
#endif
	struct resolve_tailhead resolve_list;
	pthread_mutex_t resolve_list_lock;
	int threads;
	pthread_t *thread;
	bool bInit, bStop;
} t_resolver;
static t_resolver resolver = { .bInit = false };

#define rlist_lock pthread_mutex_lock(&resolver.resolve_list_lock)
#define rlist_unlock pthread_mutex_unlock(&resolver.resolve_list_lock)

static void resolver_clear_list(void)
{
	struct resolve_item *ri;

	for (;;)
	{
		ri = TAILQ_FIRST(&resolver.resolve_list);
		if (!ri) break;
		TAILQ_REMOVE(&resolver.resolve_list, ri, next);
		free(ri);
	}
}

int resolver_thread_count(void)
{
	return resolver.bInit ? resolver.threads : 0;
}
 
static void *resolver_thread(void *arg)
{
	int r;
	sigset_t signal_mask;

	sigemptyset(&signal_mask);
	sigaddset(&signal_mask, SIG_BREAK);

	//printf("resolver_thread %d start\n",syscall(SYS_gettid));
	for(;;)
	{
		if (resolver.bStop) break;
		r = sem_wait(resolver.sem);
		if (resolver.bStop) break;
		if (r)
		{
			if (errno!=EINTR)
			{
				DLOG_PERROR("sem_wait (resolver_thread)");
				break; // fatal err
			}
		}
		else
		{
			struct resolve_item *ri;
			ssize_t wr;

			rlist_lock;
			ri = TAILQ_FIRST(&resolver.resolve_list);
			if (ri) TAILQ_REMOVE(&resolver.resolve_list, ri, next);
			rlist_unlock;

			if (ri)
			{
#ifdef ANDROID_APP
				// ZAPRETTV: resolve via TCP DNS instead of the poisoned system resolver
				memset(&ri->ss, 0, sizeof(ri->ss));
				ri->ga_res = dns_resolve_tcp(ri->dom, &ri->ss.sa4);
				if (!ri->ga_res)
					ri->ss.sa4.sin_port = htons(ri->port);
#else
				struct addrinfo *ai,hints;
				char sport[6];

				//printf("THREAD %d GOT JOB %s\n", syscall(SYS_gettid), ri->dom);
				snprintf(sport,sizeof(sport),"%u",ri->port);
				memset(&hints, 0, sizeof(struct addrinfo));
				hints.ai_socktype = SOCK_STREAM;
				// unfortunately getaddrinfo cannot be interrupted with a signal. we cannot cancel a query
				ri->ga_res = getaddrinfo(ri->dom,sport,&hints,&ai);
				if (!ri->ga_res)
				{
					if (ai->ai_addrlen>sizeof(ri->ss))
					{
						DLOG_ERR("getaddrinfo returned too large address\n");
						ri->ga_res = EAI_FAIL;
					}
					else
						memcpy(&ri->ss, ai->ai_addr, ai->ai_addrlen);
					freeaddrinfo(ai);
				}
#endif
				//printf("THREAD %d END JOB %s  FIRST=%p\n", syscall(SYS_gettid), ri->dom, TAILQ_FIRST(&resolver.resolve_list));

				// never interrupt this
				pthread_sigmask(SIG_BLOCK, &signal_mask, NULL);
				wr = write(resolver.fd_signal_pipe,&ri,sizeof(void*));
				if (wr<0)
				{
					free(ri);
					DLOG_PERROR("write resolve_pipe");
				}
				else if (wr!=sizeof(void*))
				{
					// partial pointer write is FATAL. in any case it will cause pointer corruption and coredump
					free(ri);
					DLOG_ERR("write resolve_pipe : not full write\n");
					exit(1000);
				}
				pthread_sigmask(SIG_UNBLOCK, &signal_mask, NULL);
			}
		}
	}
	//printf("resolver_thread %d exit\n",syscall(SYS_gettid));
	return NULL;
}

static void sigbreak(int sig)
{
}

void resolver_deinit(void)
{
	if (resolver.bInit)
	{
		resolver.bStop = true;

#ifdef ANDROID_APP
		// ZAPRETTV: a resolver thread may be stuck inside getaddrinfo(), which cannot be
		// interrupted by a signal. The native process is killed by the app right after
		// tpws main() returns, so do not block shutdown waiting for such a thread.
		for (int t = 0; t < resolver.threads; t++)
			sem_post(resolver.sem);
		return;
#else
		// wait all threads to terminate
		for (int t = 0; t < resolver.threads; t++)
			pthread_kill(resolver.thread[t], SIGUSR1);
		for (int t = 0; t < resolver.threads; t++)
		{
			pthread_kill(resolver.thread[t], SIGUSR1);
			pthread_join(resolver.thread[t], NULL);
		}
#endif
	
		pthread_mutex_destroy(&resolver.resolve_list_lock);
		free(resolver.thread);

		#ifdef __APPLE__
			sem_close(resolver.sem);
		#else
			sem_destroy(resolver.sem);
		#endif

		resolver_clear_list();

		memset(&resolver,0,sizeof(resolver));
	}
}

bool resolver_init(int threads, int fd_signal_pipe)
{
	int t;
	struct sigaction action;

	if (threads<1 || resolver.bInit) return false;

	memset(&resolver,0,sizeof(resolver));
	resolver.bInit = true;

#ifdef __APPLE__
	// MacOS does not support unnamed semaphores

	char sn[64];
	snprintf(sn,sizeof(sn),"%s_%d",sem_name,getpid());
	resolver.sem = sem_open(sn,O_CREAT,0600,0);
	if (resolver.sem==SEM_FAILED)
	{
		DLOG_PERROR("sem_open");
		goto ex;
	}
	// unlink immediately to remove tails
	sem_unlink(sn);
#else
	if (sem_init(&resolver._sem,0,0)==-1)
	{	
		DLOG_PERROR("sem_init");
		goto ex;
	}
	resolver.sem = &resolver._sem;
#endif

	if (pthread_mutex_init(&resolver.resolve_list_lock, NULL)) goto ex;

	resolver.fd_signal_pipe = fd_signal_pipe;
	TAILQ_INIT(&resolver.resolve_list);

	// start as many threads as we can up to specified number
	resolver.thread = malloc(sizeof(pthread_t)*threads);
	if (!resolver.thread) goto ex;

	memset(&action,0,sizeof(action));
	action.sa_handler = sigbreak;
	sigaction(SIG_BREAK, &action, NULL);


	pthread_attr_t attr;
	if (pthread_attr_init(&attr)) goto ex;
#ifndef __APPLE__
	// somebody reported stack size crashes on macos
	// set minimum thread stack size

	if (pthread_attr_setstacksize(&attr,PTHREAD_STACK_MIN>32768 ? PTHREAD_STACK_MIN : 32768))
	{
		pthread_attr_destroy(&attr);
		goto ex;
	}
#endif

	for(t=0, resolver.threads=threads ; t<threads ; t++)
	{
		if (pthread_create(resolver.thread + t, &attr, resolver_thread, NULL))
		{
			resolver.threads=t;
			break;
		}
	}
	pthread_attr_destroy(&attr);
	if (!resolver.threads) goto ex;

	return true;

ex:
	resolver_deinit();
	return false;
}



struct resolve_item *resolver_queue(const char *dom, uint16_t port, void *ptr)
{
	struct resolve_item *ri = calloc(1,sizeof(struct resolve_item));
	if (!ri) return NULL;

	strncpy(ri->dom,dom,sizeof(ri->dom));
	ri->dom[sizeof(ri->dom)-1] = 0;
	ri->port = port;
	ri->ptr = ptr;

	rlist_lock;
	TAILQ_INSERT_TAIL(&resolver.resolve_list, ri, next);
	rlist_unlock;
	if (sem_post(resolver.sem)<0)
	{
		DLOG_PERROR("resolver_queue sem_post");
		free(ri);
		return NULL;
	}
	return ri;
}
