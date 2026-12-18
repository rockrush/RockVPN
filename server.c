/* RVPN server: TUN <-> UDP/TCP relay with password authentication */
#include "util.h"
#include "tun.h"
#include "config.h"
#include "packet.h"
#include "transport.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define MAX_CLIENTS 64
#define BUF_SIZE	TR_MAX_FRAME
#define CLIENT_IDLE_TIMEOUT 180   /* seconds */

typedef enum { CS_NEW = 1, CS_CHALLENGED, CS_AUTHED } cli_state_t;

typedef struct {
	int used;
	cli_state_t state;
	struct sockaddr_in6 addr;	/* client's transport address (v4-mapped if v4) */
	hello_payload_t req;		/* addresses requested in HELLO */
	uint8_t  challenge[RVPN_CHALLENGE_LEN];
	uint32_t vpn4;			/* assigned virtual IPv4, host order */
	uint8_t  vpn6[16];		/* assigned virtual IPv6 */
	time_t   last_seen;
	tcp_stream_t tcp;		/* TCP only; tcp.fd = -1 for UDP */
} client_t;

static client_t clients[MAX_CLIENTS];
static tun_dev_t g_tun;
static transport_t g_tr = { .fd = -1 };
static uint32_t g_tx_seq = 0;
static uint32_t g_session = 0;
static uint32_t g_pool_lo, g_pool_hi;
static uint8_t  g_server6[16];
static int g_mtu;
static volatile int g_stop = 0;

static void on_signal(int sig) { (void)sig; g_stop = 1; }

static void reset_client(int i)
{
	if (clients[i].tcp.fd >= 0)
		tr_tcp_close(&clients[i].tcp);
	memset(&clients[i], 0, sizeof(clients[i]));
	clients[i].tcp.fd = -1;
}

/* ---------- address helpers ---------- */
static uint32_t ip4_host(const char *s)
{
	uint32_t a;
	if (inet_pton(AF_INET, s, &a) != 1) return 0;
	return ntohl(a);
}

static int same_peer(const struct sockaddr_in6 *a, const struct sockaddr_in6 *b)
{
	return a->sin6_port == b->sin6_port && memcmp(&a->sin6_addr, &b->sin6_addr, 16) == 0;
}

static int find_client(const struct sockaddr_in6 *a)
{
	for (int i = 0; i < MAX_CLIENTS; i++)
		if (clients[i].used && same_peer(&clients[i].addr, a)) return i;
	return -1;
}

static int client_by_ip4(uint32_t h)
{
	for (int i = 0; i < MAX_CLIENTS; i++)
		if (clients[i].used && clients[i].state == CS_AUTHED && clients[i].vpn4 == h)
			return i;
	return -1;
}

static int client_by_ip6(const uint8_t a[16])
{
	for (int i = 0; i < MAX_CLIENTS; i++)
		if (clients[i].used && clients[i].state == CS_AUTHED && memcmp(clients[i].vpn6, a, 16) == 0)
			return i;
	return -1;
}

static uint32_t alloc_ip4(uint32_t requested)
{
	if (requested && requested >= g_pool_lo && requested <= g_pool_hi && client_by_ip4(requested) < 0)
		return requested;
	for (uint32_t h = g_pool_lo; h <= g_pool_hi; h++)
		if (client_by_ip4(h) < 0) return h;
	return 0;
}

static void derive_ip6(uint8_t out[16], uint32_t h4)
{
	memcpy(out, g_server6, 16);
	uint32_t n = htonl(h4);
	memcpy(out + 12, &n, 4);
}

static int assign_addresses(client_t *c, const hello_payload_t *req)
{
	uint32_t v4 = alloc_ip4(ntohl(req->ipv4));
	if (!v4)
		return -1;
	c->vpn4 = v4;
	derive_ip6(c->vpn6, v4);
	if (req->ipv6[0] || req->ipv6[1]) {
		if (memcmp(req->ipv6, g_server6, 8) == 0)
			memcpy(c->vpn6, req->ipv6, 16);
	}
	return 0;
}

/* ---------- sending ---------- */
static int send_frame(const vpn_config_t *cfg, client_t *c, const struct sockaddr_in6 *peer,
		      uint8_t type, const uint8_t *payload, size_t plen)
{
	static uint8_t buf[BUF_SIZE];
	vpn_packet_t p;
	memset(&p, 0, sizeof(p));
	p.type = type;
	p.session_id = g_session;
	p.seq = g_tx_seq++;
	p.ts = (uint64_t)time(NULL);
	p.compressed = cfg->compress;
	p.payload = (uint8_t *)payload;
	p.payload_len = plen;
	size_t outlen = 0;
	if (packet_encode(&cfg->format, &p, buf, sizeof(buf), &outlen) < 0) {
		log_msg(LOG_ERROR, "encode failed");
		return -1;
	}
	if (g_tr.type == TR_TCP)
		return c ? tr_tcp_send(&c->tcp, buf, outlen) : -1;
	const struct sockaddr_in6 *dst = c ? &c->addr : peer;
	if (!dst) return -1;
	return tr_udp_send(&g_tr, dst, buf, outlen);
}

static int send_client(const vpn_config_t *cfg, client_t *c, uint8_t type, const uint8_t *payload, size_t plen)
{
	return send_frame(cfg, c, NULL, type, payload, plen);
}

static int send_auth_ok(const vpn_config_t *cfg, client_t *c)
{
	/* Addresses, MTU and the VPN gateways/netmask/prefix all come from the
	 * server configuration: the client does not configure any of them. */
	uint8_t payload[sizeof(hello_payload_t) + sizeof(route_payload_t)];
	hello_payload_t *ack = (hello_payload_t *)payload;
	route_payload_t *rp = (route_payload_t *)(payload + sizeof(hello_payload_t));
	memset(payload, 0, sizeof(payload));
	ack->ipv4 = htonl(c->vpn4);
	memcpy(ack->ipv6, c->vpn6, 16);
	ack->mtu = htons((uint16_t)g_mtu);
	parse_ip(cfg->addr4, &rp->gateway4, sizeof(rp->gateway4));
	parse_ip(cfg->netmask4, &rp->netmask4, sizeof(rp->netmask4));
	parse_ip(cfg->addr6, rp->gateway6, sizeof(rp->gateway6));
	rp->prefix6 = (uint8_t)cfg->prefix6;
	return send_client(cfg, c, PKT_AUTH_OK, payload, sizeof(payload));
}

static void send_auth_fail(const vpn_config_t *cfg, const struct sockaddr_in6 *peer, client_t *c)
{
	send_frame(cfg, c, peer, PKT_AUTH_FAIL, NULL, 0);
}

static void log_registered(const client_t *c)
{
	char b4[64], b6[64], peerb[64];
	log_msg(LOG_INFO, "client %s:%d authenticated v4=%s v6=%s",
		inet_ntop(AF_INET6, &c->addr.sin6_addr, peerb, sizeof(peerb)) ? peerb : "?",
		ntohs(c->addr.sin6_port), fmt_ip4(htonl(c->vpn4), b4, sizeof(b4)),
		fmt_ip6(c->vpn6, b6, sizeof(b6)));
}

/* ---------- event handlers ---------- */
static void handle_tun(const vpn_config_t *cfg)
{
	static uint8_t buf[BUF_SIZE];
	ssize_t n = read(g_tun.fd, buf, sizeof(buf));
	if (n <= 0) {
		if (n < 0 && errno != EAGAIN) log_msg(LOG_ERROR, "TUN read: %s", strerror(errno));
		return;
	}
	uint8_t dst[16]; size_t dlen = 0;
	int r = ip_dest(buf, (size_t)n, dst, &dlen);
	if (r <= 0) {
		log_msg(LOG_DEBUG, "non-IP packet from TUN (%zd bytes)", n);
		return;
	}
	int idx = -1;
	if (dlen == 4) {
		uint32_t h; memcpy(&h, dst, 4); h = ntohl(h);
		idx = client_by_ip4(h);
	} else if (dlen == 16) {
		idx = client_by_ip6(dst);
	}
	if (idx < 0) {
		char a[64];
		if (dlen == 4) {
			uint32_t h; memcpy(&h, dst, 4);
			fmt_ip4(ntohl(h), a, sizeof(a));
		} else fmt_ip6(dst, a, sizeof(a));
		log_msg(LOG_DEBUG, "no client for %s, drop", a);
		return;
	}
	send_client(cfg, &clients[idx], PKT_DATA, buf, (size_t)n);
}

static void handle_hello(const vpn_config_t *cfg, const struct sockaddr_in6 *peer, const vpn_packet_t *p)
{
	hello_payload_t hp;
	memset(&hp, 0, sizeof(hp));
	if (p->payload_len >= sizeof(hp)) memcpy(&hp, p->payload, sizeof(hp));

	int idx = find_client(peer);
	if (idx < 0) {
		idx = -1;
		for (int i = 0; i < MAX_CLIENTS; i++)
			if (!clients[i].used) { idx = i; break; }
		if (idx < 0) {
			log_msg(LOG_WARN, "client table full");
			return;
		}
		reset_client(idx);
		clients[idx].used = 1;
	}
	client_t *c = &clients[idx];
	c->addr = *peer;
	c->req = hp;
	c->vpn4 = 0;
	memset(c->vpn6, 0, 16);
	c->last_seen = time(NULL);

	/* Empty password keeps the original behaviour: no authentication. */
	if (!cfg->password[0]) {
		if (assign_addresses(c, &hp) < 0) {
			log_msg(LOG_WARN, "no free IPv4 for client");
			reset_client(idx);
			return;
		}
		c->state = CS_AUTHED;
		log_registered(c);
		send_auth_ok(cfg, c);
		return;
	}

	if (random_bytes(c->challenge, sizeof(c->challenge)) < 0) {
		log_msg(LOG_ERROR, "cannot generate challenge");
		reset_client(idx);
		return;
	}
	c->state = CS_CHALLENGED;
	challenge_payload_t cp;
	memset(&cp, 0, sizeof(cp));
	memcpy(cp.challenge, c->challenge, sizeof(cp.challenge));
	cp.mtu = htons((uint16_t)g_mtu);
	send_client(cfg, c, PKT_HELLO_ACK, (const uint8_t *)&cp, sizeof(cp));
	char peerb[64];
	log_msg(LOG_DEBUG, "challenge sent to %s:%d",
		inet_ntop(AF_INET6, &peer->sin6_addr, peerb, sizeof(peerb)) ? peerb : "?", ntohs(peer->sin6_port));
}

static void handle_auth(const vpn_config_t *cfg, const struct sockaddr_in6 *peer, const vpn_packet_t *p)
{
	int idx = find_client(peer);
	if (idx < 0 || clients[idx].state != CS_CHALLENGED || p->payload_len < 32) {
		send_auth_fail(cfg, peer, idx >= 0 ? &clients[idx] : NULL);
		return;
	}
	client_t *c = &clients[idx];
	uint8_t expect[32];
	auth_hash(cfg->password, c->challenge, sizeof(c->challenge), expect);
	if (!digest_eq(expect, p->payload)) {
		char peerb[64];
		log_msg(LOG_WARN, "authentication failed for %s:%d",
			inet_ntop(AF_INET6, &peer->sin6_addr, peerb, sizeof(peerb)) ? peerb : "?", ntohs(peer->sin6_port));
		send_auth_fail(cfg, peer, c);
		reset_client(idx);
		return;
	}
	if (assign_addresses(c, &c->req) < 0) {
		log_msg(LOG_WARN, "no free IPv4 for authenticated client");
		reset_client(idx);
		return;
	}
	c->state = CS_AUTHED;
	log_registered(c);
	send_auth_ok(cfg, c);
}

/* Common packet dispatcher. idx_hint >= 0 for TCP (connection known); -1 for UDP. */
static void handle_packet(const vpn_config_t *cfg, const uint8_t *buf, size_t len, const struct sockaddr_in6 *peer, int idx_hint)
{
	vpn_packet_t p;
	if (packet_decode(&cfg->format, buf, len, &p) < 0) {
		log_msg(LOG_DEBUG, "decode failed (%zu bytes)", len);
		return;
	}
	int idx = idx_hint >= 0 ? idx_hint : find_client(peer);
	if (idx >= 0) clients[idx].last_seen = time(NULL);

	switch (p.type) {
	case PKT_HELLO:
		handle_hello(cfg, peer, &p);
		break;
	case PKT_AUTH:
		handle_auth(cfg, peer, &p);
		break;
	case PKT_DATA:
		if (idx < 0 || clients[idx].state != CS_AUTHED) {
			send_auth_fail(cfg, peer, idx >= 0 ? &clients[idx] : NULL);
			break;
		}
		{
			ssize_t w = write(g_tun.fd, p.payload, p.payload_len);
			if (w < 0) log_msg(LOG_ERROR, "TUN write: %s", strerror(errno));
		}
		break;
	case PKT_KEEPALIVE:
		/* Reply so the client can detect a half-open / dead TCP connection. */
		if (idx >= 0 && clients[idx].state == CS_AUTHED)
			send_client(cfg, &clients[idx], PKT_KA_ACK, NULL, 0);
		break;
	default:
		log_msg(LOG_DEBUG, "unhandled packet type %u", p.type);
		break;
	}
}

static void handle_udp_datagram(const vpn_config_t *cfg)
{
	static uint8_t buf[BUF_SIZE];
	struct sockaddr_in6 peer;
	size_t len = 0;
	if (tr_udp_recv(&g_tr, buf, sizeof(buf), &peer, &len) < 0)
		return;
	handle_packet(cfg, buf, len, &peer, -1);
}

static void handle_tcp_accept(const vpn_config_t *cfg)
{
	(void)cfg;
	struct sockaddr_in6 peer;
	tcp_stream_t stream;
	int fd;
	while ((fd = tr_accept(&g_tr, &peer, &stream)) >= 0) {
		int idx = -1;
		for (int i = 0; i < MAX_CLIENTS; i++)
			if (!clients[i].used) { idx = i; break; }
		if (idx < 0) {
			log_msg(LOG_WARN, "client table full, rejecting TCP connection");
			tr_tcp_close(&stream);
			continue;
		}
		reset_client(idx);
		clients[idx].used = 1;
		clients[idx].state = CS_NEW;
		clients[idx].addr = peer;
		clients[idx].last_seen = time(NULL);
		clients[idx].tcp = stream;
		char peerb[64];
		log_msg(LOG_DEBUG, "TCP connection from %s:%d",
			inet_ntop(AF_INET6, &peer.sin6_addr, peerb, sizeof(peerb)) ? peerb : "?", ntohs(peer.sin6_port));
	}
}

static void handle_tcp_client(const vpn_config_t *cfg, int idx)
{
	static uint8_t buf[BUF_SIZE];
	for (;;) {
		if (!clients[idx].used || clients[idx].tcp.fd < 0)
			return;
		size_t len = 0;
		int r = tr_tcp_recv(&clients[idx].tcp, buf, sizeof(buf), &len);
		if (r == 1) {
			handle_packet(cfg, buf, len, &clients[idx].addr, idx);
		} else if (r == 0) {
			return;
		} else {
			log_msg(LOG_DEBUG, "TCP client disconnected");
			reset_client(idx);
			return;
		}
	}
}

static void cleanup_idle(void)
{
	time_t now = time(NULL);
	for (int i = 0; i < MAX_CLIENTS; i++) {
		if (clients[i].used && now - clients[i].last_seen > CLIENT_IDLE_TIMEOUT) {
			log_msg(LOG_INFO, "client timed out (slot %d)", i);
			reset_client(i);
		}
	}
}

/* ---------- main ---------- */
int main(int argc, char **argv)
{
	const char *conf = (argc > 1) ? argv[1] : "server.conf";
	vpn_config_t cfg;
	config_defaults(&cfg, 1);
	if (config_load(conf, &cfg, 1) < 0) return 1;

	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);

	if (parse_ip(cfg.addr6, g_server6, sizeof(g_server6)) != 16) {
		log_msg(LOG_ERROR, "bad addr6 '%s'", cfg.addr6);
		return 1;
	}
	g_pool_lo = ip4_host(cfg.pool_start);
	g_pool_hi = ip4_host(cfg.pool_end);
	if (!g_pool_lo || g_pool_hi < g_pool_lo) {
		log_msg(LOG_ERROR, "bad IPv4 pool %s-%s", cfg.pool_start, cfg.pool_end);
		return 1;
	}
	g_mtu = cfg.mtu;
	g_session = (uint32_t)time(NULL) ^ (uint32_t)getpid();
	tr_type_t type = tr_parse(cfg.transport);

	if (tun_open(&g_tun, cfg.dev) < 0) return 1;
	uint32_t a4, m4;
	parse_ip(cfg.addr4, &a4, sizeof(a4));
	parse_ip(cfg.netmask4, &m4, sizeof(m4));
	if (tun_set_ipv4(&g_tun, a4, m4) < 0) return 1;
	uint8_t a6[16];
	parse_ip(cfg.addr6, a6, sizeof(a6));
	if (tun_set_ipv6(&g_tun, a6, cfg.prefix6) < 0)
		log_msg(LOG_WARN, "IPv6 setup failed (continuing with IPv4 only)");
	if (tun_set_mtu(&g_tun, g_mtu) < 0) return 1;
	if (tun_set_up(&g_tun) < 0) return 1;

	if (tr_server_open(&g_tr, cfg.local, cfg.port, type) < 0) return 1;
	log_msg(LOG_INFO, "RVPN server listening on %s:%d/%s (TUN %s, MTU %d, auth %s)",
		cfg.local, cfg.port, tr_name(type), g_tun.name, g_mtu, cfg.password[0] ? "enabled" : "disabled");

	struct pollfd fds[MAX_CLIENTS + 2];
	int slot_of[MAX_CLIENTS + 2];
	while (!g_stop) {
		nfds_t n = 0;
		fds[n].fd = g_tun.fd; fds[n].events = POLLIN; slot_of[n] = -1; n++;
		fds[n].fd = g_tr.fd;  fds[n].events = POLLIN; slot_of[n] = -1; n++;
		if (type == TR_TCP) {
			for (int i = 0; i < MAX_CLIENTS; i++) {
				if (clients[i].used && clients[i].tcp.fd >= 0) {
					fds[n].fd = clients[i].tcp.fd;
					fds[n].events = POLLIN;
					slot_of[n] = i;
					n++;
				}
			}
		}
		int rc = poll(fds, n, 1000);
		if (rc < 0) {
			if (errno == EINTR) continue;
			log_msg(LOG_ERROR, "poll: %s", strerror(errno));
			break;
		}
		if (fds[0].revents & POLLIN) handle_tun(&cfg);
		if (fds[1].revents & POLLIN) {
			if (type == TR_UDP) handle_udp_datagram(&cfg);
			else handle_tcp_accept(&cfg);
		}
		if (type == TR_TCP) {
			for (nfds_t k = 2; k < n; k++) {
				if (fds[k].revents & (POLLIN | POLLERR | POLLHUP))
					handle_tcp_client(&cfg, slot_of[k]);
			}
		}
		cleanup_idle();
	}

	log_msg(LOG_INFO, "server shutting down");
	for (int i = 0; i < MAX_CLIENTS; i++)
		if (clients[i].used) reset_client(i);
	tr_close(&g_tr);
	tun_close(&g_tun);
	return 0;
}
