/* UDP datagram / TCP stream transport abstraction.
 *
 * UDP: one RVPN packet per datagram, no extra framing.
 * TCP: each RVPN packet is preceded by a 4-byte network-order length.
 *	  TCP is a connected stream, so the server keeps one connection per
 *	  client and the client reconnects + re-authenticates if it drops.
 */
#ifndef RVPN_TRANSPORT_H
#define RVPN_TRANSPORT_H

#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>

#define TR_MAX_FRAME 70000

typedef enum { TR_UDP = 0, TR_TCP = 1 } tr_type_t;

typedef struct {
	tr_type_t type;
	int fd;				/* server: socket/listener; client: socket/conn */
	struct sockaddr_in6 target;	/* client: server address */
} transport_t;

/* Per-connection receive state (TCP only). */
typedef struct {
	int fd;
	uint8_t rx[TR_MAX_FRAME + 4];
	size_t rx_len;
	size_t want;			/* 0 = waiting for 4-byte length header */
} tcp_stream_t;

const char *tr_name(tr_type_t t);
tr_type_t tr_parse(const char *s);  /* returns TR_UDP for unknown (caller validates) */

int tr_server_open(transport_t *t, const char *local, int port, tr_type_t type);
int tr_client_open(transport_t *t, const char *server, int port, tr_type_t type);
void tr_close(transport_t *t);

/* Server UDP datagram I/O */
int  tr_udp_recv(const transport_t *t, uint8_t *buf, size_t cap, struct sockaddr_in6 *peer, size_t *len);
int  tr_udp_send(const transport_t *t, const struct sockaddr_in6 *peer, const uint8_t *buf, size_t len);

/* Server TCP: accept a connection (nonblocking listener). */
int  tr_accept(const transport_t *t, struct sockaddr_in6 *peer, tcp_stream_t *out);
void tr_tcp_init(tcp_stream_t *s, int fd);
void tr_tcp_close(tcp_stream_t *s);

/* TCP framed I/O on a connected descriptor.
 * recv: 1 = complete frame in out, 0 = need more data / would block, -1 = closed/error. */
int  tr_tcp_recv(tcp_stream_t *s, uint8_t *out, size_t cap, size_t *len);
int  tr_tcp_send(tcp_stream_t *s, const uint8_t *buf, size_t len);

/* Client-side unified I/O */
int  tr_client_send(const transport_t *t, tcp_stream_t *s, const uint8_t *buf, size_t len);
int  tr_client_recv(const transport_t *t, tcp_stream_t *s, uint8_t *buf, size_t cap, size_t *len);

#endif
