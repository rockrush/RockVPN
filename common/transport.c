/* transport.c - UDP datagram and TCP stream transports */
#define _GNU_SOURCE
#include "transport.h"
#include "util.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

const char *tr_name(tr_type_t t)
{
	return t == TR_TCP ? "tcp" : "udp";
}

tr_type_t tr_parse(const char *s)
{
	return (s && !strcmp(s, "tcp")) ? TR_TCP : TR_UDP;
}

static int set_nonblock(int fd)
{
	int fl = fcntl(fd, F_GETFL, 0);
	return fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}

/* OS-level liveness detection plus low-latency tunnel traffic. */
static void tune_tcp(int fd)
{
	int on = 1;
	setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &on, sizeof(on));
#ifdef TCP_KEEPIDLE
	int idle = 30;
	setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, &idle, sizeof(idle));
	int intvl = 10;
	setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &intvl, sizeof(intvl));
	int cnt = 3;
	setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, &cnt, sizeof(cnt));
#endif
	setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof(on));
}

static int fill_addr(const char *host, int port, struct sockaddr_in6 *out)
{
	memset(out, 0, sizeof(*out));
	out->sin6_family = AF_INET6;
	out->sin6_port = htons((uint16_t)port);
	if (strchr(host, ':')) {
		return inet_pton(AF_INET6, host, &out->sin6_addr) == 1 ? 0 : -1;
	}
	struct in_addr a4;
	if (inet_pton(AF_INET, host, &a4) != 1) return -1;
	uint8_t *b = (uint8_t *)&out->sin6_addr;
	b[10] = 0xff; b[11] = 0xff;
	memcpy(b + 12, &a4, 4);
	return 0;
}

int tr_server_open(transport_t *t, const char *local, int port, tr_type_t type)
{
	int s = socket(AF_INET6, type == TR_TCP ? SOCK_STREAM : SOCK_DGRAM, 0);
	if (s < 0) { log_msg(LOG_ERROR, "socket: %s", strerror(errno)); return -1; }

	int off = 0, on = 1;
	setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, &off, sizeof(off));
	setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));

	struct sockaddr_in6 addr;
	if (fill_addr(local, port, &addr) < 0) {
		log_msg(LOG_ERROR, "bad local address '%s'", local);
		close(s);
		return -1;
	}
	/* Dual-stack wildcard must be ::, not ::ffff:0.0.0.0 */
	if (!strcmp(local, "0.0.0.0"))
		memset(&addr.sin6_addr, 0, sizeof(addr.sin6_addr));

	if (bind(s, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
		log_msg(LOG_ERROR, "bind: %s", strerror(errno));
		close(s);
		return -1;
	}
	if (type == TR_TCP) {
		if (listen(s, 64) < 0) { log_msg(LOG_ERROR, "listen: %s", strerror(errno)); close(s); return -1; }
	}
	set_nonblock(s);

	t->type = type;
	t->fd = s;
	return 0;
}

int tr_client_open(transport_t *t, const char *server, int port, tr_type_t type)
{
	if (fill_addr(server, port, &t->target) < 0) {
		log_msg(LOG_ERROR, "bad server address '%s'", server);
		return -1;
	}
	int s = socket(AF_INET6, type == TR_TCP ? SOCK_STREAM : SOCK_DGRAM, 0);
	if (s < 0) { log_msg(LOG_ERROR, "socket: %s", strerror(errno)); return -1; }
	int off = 0;
	setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, &off, sizeof(off));

	if (type == TR_TCP) {
		set_nonblock(s);
		int rc = connect(s, (struct sockaddr *)&t->target, sizeof(t->target));
		if (rc < 0 && errno != EINPROGRESS) {
			log_msg(LOG_WARN, "connect: %s", strerror(errno));
			close(s);
			return -1;
		}
		if (rc < 0) {
			struct pollfd p = { s, POLLOUT, 0 };
			int pr = poll(&p, 1, 5000);
			int err = 0;
			socklen_t el = sizeof(err);
			if (pr <= 0 || getsockopt(s, SOL_SOCKET, SO_ERROR, &err, &el) < 0 || err != 0) {
				log_msg(LOG_WARN, "connect to %s:%d failed: %s", server, port,
						strerror(err ? err : (pr < 0 ? errno : ETIMEDOUT)));
				close(s);
				return -1;
			}
		}
		if (type == TR_TCP)
			tune_tcp(s);
	}
	t->type = type;
	t->fd = s;
	return 0;
}

void tr_close(transport_t *t)
{
	if (t->fd >= 0) close(t->fd);
	t->fd = -1;
}

/* ---------- UDP ---------- */
int tr_udp_recv(const transport_t *t, uint8_t *buf, size_t cap,
				struct sockaddr_in6 *peer, size_t *len)
{
	socklen_t sl = sizeof(*peer);
	ssize_t n = recvfrom(t->fd, buf, cap, 0, (struct sockaddr *)peer, &sl);
	if (n <= 0) return -1;
	*len = (size_t)n;
	return 0;
}

int tr_udp_send(const transport_t *t, const struct sockaddr_in6 *peer,
				const uint8_t *buf, size_t len)
{
	return sendto(t->fd, buf, len, 0,
				  (const struct sockaddr *)peer, sizeof(*peer)) < 0 ? -1 : 0;
}

/* ---------- TCP ---------- */
void tr_tcp_init(tcp_stream_t *s, int fd)
{
	s->fd = fd;
	s->rx_len = 0;
	s->want = 0;
}

int tr_accept(const transport_t *t, struct sockaddr_in6 *peer, tcp_stream_t *out)
{
	socklen_t sl = sizeof(*peer);
	int fd = accept(t->fd, (struct sockaddr *)peer, &sl);
	if (fd < 0) return -1;
	set_nonblock(fd);
	tune_tcp(fd);
	tr_tcp_init(out, fd);
	return fd;
}

void tr_tcp_close(tcp_stream_t *s)
{
	if (s->fd >= 0) close(s->fd);
	s->fd = -1;
	s->rx_len = 0;
	s->want = 0;
}

int tr_tcp_recv(tcp_stream_t *s, uint8_t *out, size_t cap, size_t *len)
{
	if (s->fd < 0) return -1;

	/* Read at least the 4-byte header, or the rest of the current frame. */
	size_t need = s->want ? s->want : 4;
	if (s->rx_len < need) {
		ssize_t r = read(s->fd, s->rx + s->rx_len, sizeof(s->rx) - s->rx_len);
		if (r > 0) {
			s->rx_len += (size_t)r;
		} else if (r == 0) {
			return -1;				 /* peer closed */
		} else if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
			return 0;
		} else {
			return -1;
		}
	}
	if (s->want == 0 && s->rx_len >= 4) {
		uint32_t n;
		memcpy(&n, s->rx, 4);
		n = ntohl(n);
		if (n == 0 || n > TR_MAX_FRAME) {
			log_msg(LOG_DEBUG, "bad TCP frame length %u", n);
			return -1;
		}
		s->want = (size_t)n + 4;
	}
	if (s->want && s->rx_len >= s->want) {
		size_t n = s->want - 4;
		if (n > cap) return -1;
		memcpy(out, s->rx + 4, n);
		size_t rest = s->rx_len - s->want;
		memmove(s->rx, s->rx + s->want, rest);
		s->rx_len = rest;
		s->want = 0;
		*len = n;
		return 1;
	}
	return 0;
}

int tr_tcp_send(tcp_stream_t *s, const uint8_t *buf, size_t len)
{
	if (s->fd < 0 || len > TR_MAX_FRAME) return -1;
	uint8_t frame[TR_MAX_FRAME + 4];
	uint32_t n = htonl((uint32_t)len);
	memcpy(frame, &n, 4);
	memcpy(frame + 4, buf, len);
	size_t off = 0, total = len + 4;
	while (off < total) {
		ssize_t w = write(s->fd, frame + off, total - off);
		if (w > 0) {
			off += (size_t)w;
		} else if (errno == EINTR) {
			continue;
		} else if (errno == EAGAIN || errno == EWOULDBLOCK) {
			struct pollfd p = { s->fd, POLLOUT, 0 };
			if (poll(&p, 1, 5000) <= 0) return -1;
		} else {
			return -1;
		}
	}
	return 0;
}

/* ---------- client unified I/O ---------- */
int tr_client_send(const transport_t *t, tcp_stream_t *s,
				   const uint8_t *buf, size_t len)
{
	if (t->type == TR_TCP) return tr_tcp_send(s, buf, len);
	return sendto(t->fd, buf, len, 0,
				  (const struct sockaddr *)&t->target, sizeof(t->target)) < 0 ? -1 : 0;
}

int tr_client_recv(const transport_t *t, tcp_stream_t *s,
				   uint8_t *buf, size_t cap, size_t *len)
{
	if (t->type == TR_TCP) return tr_tcp_recv(s, buf, cap, len);
	socklen_t sl = sizeof(t->target);
	ssize_t n = recvfrom(t->fd, buf, cap, 0, (struct sockaddr *)&t->target, &sl);
	if (n <= 0) return -1;
	*len = (size_t)n;
	return 0;
}
