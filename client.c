/* RVPN client over UDP or TCP, with password authentication */
#include "util.h"
#include "tun.h"
#include "config.h"
#include "packet.h"
#include "transport.h"
#include "route.h"

#include <arpa/inet.h>
#include <errno.h>
#include <linux/rtnetlink.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define BUF_SIZE TR_MAX_FRAME

typedef enum { ST_INIT, ST_HELLO_SENT, ST_AUTH_SENT, ST_CONNECTED } cli_state_t;

static tun_dev_t g_tun;
static transport_t g_tr = { .fd = -1 };
static tcp_stream_t g_tcp = { .fd = -1 };
static uint32_t g_tx_seq = 0;
static uint32_t g_session = 0;
static cli_state_t g_state = ST_INIT;
static uint8_t g_challenge[RVPN_CHALLENGE_LEN];
static int g_mtu;
static int g_exit_code = 0;
static int g_link_down = 0;
static time_t g_last_ack = 0;        /* last keepalive reply from the server */
static cli_state_t g_warned_state = ST_CONNECTED;
static volatile int g_stop = 0;

/* Routes installed for the full tunnel, restored on exit. */
typedef struct {
	int active;
	int server_route_added;	/* /32 route was installed (IPv4 server only) */
	int orig_modified;	/* original default's metric was raised */
	route4_t orig;		/* original default route */
	route4_t server;	/* /32 route to VPN server via original gateway */
	route4_t tunnel;	/* new default via VPN gateway */
	int active6;
	int server6_route_added;
	int orig6_modified;
	route6_t orig6;
	route6_t server6;	/* /128 route to VPN server via original IPv6 gateway */
	route6_t tunnel6;
} route_state_t;
static route_state_t g_routes;

static void on_signal(int sig) { (void)sig; g_stop = 1; }

/* (Re)open the underlying transport. */
static int open_link(const vpn_config_t *cfg)
{
	tr_close(&g_tr);
	tr_tcp_close(&g_tcp);
	if (tr_client_open(&g_tr, cfg->server, cfg->port, tr_parse(cfg->transport)) < 0)
		return -1;
	if (g_tr.type == TR_TCP)
		tr_tcp_init(&g_tcp, g_tr.fd);
	return 0;
}

static int send_packet(const vpn_config_t *cfg, uint8_t type, const uint8_t *payload, size_t plen, int is_ipv6)
{
	static uint8_t buf[BUF_SIZE];
	vpn_packet_t p;
	memset(&p, 0, sizeof(p));
	p.type = type;
	p.session_id = g_session;
	p.seq = g_tx_seq++;
	p.ts = (uint64_t)time(NULL);
	p.is_ipv6 = is_ipv6;
	p.payload = (uint8_t *)payload;
	p.payload_len = plen;
	size_t outlen = 0;
	p.compressed = cfg->compress;
	if (packet_encode(&cfg->format, &p, buf, sizeof(buf), &outlen) < 0) return -1;
	if (tr_client_send(&g_tr, &g_tcp, buf, outlen) < 0) {
		if (g_tr.type == TR_TCP) g_link_down = 1;
		return -1;
	}
	return 0;
}

static void send_hello(const vpn_config_t *cfg)
{
	/* No requested addresses: the server assigns everything in AUTH_OK. */
	hello_payload_t hp;
	memset(&hp, 0, sizeof(hp));
	hp.mtu = htons((uint16_t)g_mtu);
	if (send_packet(cfg, PKT_HELLO, (const uint8_t *)&hp, sizeof(hp), 0) < 0)
		log_msg(LOG_WARN, "send HELLO failed");
	else
		log_msg(LOG_DEBUG, "HELLO sent");
	g_state = ST_HELLO_SENT;
}

static void send_auth(const vpn_config_t *cfg)
{
	auth_payload_t ap;
	auth_hash(cfg->password, g_challenge, sizeof(g_challenge), ap.hash);
	if (send_packet(cfg, PKT_AUTH, (const uint8_t *)&ap, sizeof(ap), 0) < 0)
		log_msg(LOG_WARN, "send AUTH failed");
	else
		log_msg(LOG_DEBUG, "authentication response sent");
	g_state = ST_AUTH_SENT;
}

/* Apply everything the server sends in AUTH_OK: local addresses, MTU, and
 * the gateways/prefixes used to install routes. The client config file does
 * not carry any of this information. */
static void apply_assigned(vpn_config_t *cfg, const hello_payload_t *ack,
						   const route_payload_t *rp)
{
	uint32_t assigned4 = ack->ipv4;			  /* network order */
	uint16_t mtu = ntohs(ack->mtu);

	if (assigned4) {
		if (tun_set_ipv4(&g_tun, assigned4, rp->netmask4) == 0) {
			fmt_ip4(assigned4, cfg->addr4, sizeof(cfg->addr4));
			fmt_ip4(rp->netmask4, cfg->netmask4, sizeof(cfg->netmask4));
			cfg->prefix4 = 0;
			for (uint32_t m = ntohl(rp->netmask4); m & 0x80000000u; m <<= 1)
				cfg->prefix4++;
			log_msg(LOG_INFO, "server assigned IPv4 %s/%d", cfg->addr4, cfg->prefix4);
		}
	}
	if (ack->ipv6[0] || ack->ipv6[1]) {
		if (tun_set_ipv6(&g_tun, ack->ipv6, rp->prefix6) == 0) {
			fmt_ip6(ack->ipv6, cfg->addr6, sizeof(cfg->addr6));
			cfg->prefix6 = rp->prefix6;
			log_msg(LOG_INFO, "server assigned IPv6 %s/%d", cfg->addr6, cfg->prefix6);
		}
	}

	/* Empty gateway = split tunnel for that address family. */
	if (rp->gateway4)
		fmt_ip4(rp->gateway4, cfg->gateway4, sizeof(cfg->gateway4));
	else
		cfg->gateway4[0] = 0;
	if (rp->gateway6[0] || rp->gateway6[1])
		fmt_ip6(rp->gateway6, cfg->gateway6, sizeof(cfg->gateway6));
	else
		cfg->gateway6[0] = 0;

	if (mtu && mtu != g_mtu) {
		if (tun_set_mtu(&g_tun, mtu) == 0) {
			g_mtu = mtu;
			log_msg(LOG_INFO, "server set MTU %d", g_mtu);
		}
	}
}

/* Keep the path to the VPN server on the original gateway, then make the
 * tunnel the default route. Everything is undone by restore_routes(). */
static void setup_routes(const vpn_config_t *cfg)
{
	if (g_routes.active)
		return;
	if (!cfg->gateway4[0])	  /* empty = split tunneling, leave routes alone */
		return;

	route4_t orig;
	int r = route4_get_default(&orig);
	if (r != 0) {
		log_msg(LOG_WARN, "no usable IPv4 default route found; not changing routes");
		return;
	}
	uint32_t gw4;
	if (parse_ip(cfg->gateway4, &gw4, sizeof(gw4)) != 4) {
		log_msg(LOG_WARN, "bad gateway4 address; not changing routes");
		return;
	}
	uint32_t server4 = 0;
	int have_server4 = (parse_ip(cfg->server, &server4, sizeof(server4)) == 4);
	if (!have_server4)
		log_msg(LOG_DEBUG, "server is IPv6; IPv4 default route cannot hijack its path");

	int tunidx = route_ifindex(cfg->dev);
	if (!tunidx) {
		log_msg(LOG_WARN, "cannot find interface %s; not changing routes", cfg->dev);
		return;
	}

	route4_t srv;
	memset(&srv, 0, sizeof(srv));
	if (have_server4) {
		srv.dst = server4;
		srv.prefixlen = 32;
		srv.gw = orig.gw;
		srv.oif = orig.oif;
		srv.table = orig.table;
		if (route4_add(&srv) < 0) {
			log_msg(LOG_WARN, "cannot install /32 route to VPN server; not changing routes");
			return;
		}
	}

	route4_t tun;
	memset(&tun, 0, sizeof(tun));
	tun.gw = gw4;
	tun.oif = tunidx;
	tun.table = orig.table;
	if (orig.metric > 1) {
		tun.metric = orig.metric - 1;   /* original default stays as fallback */
	} else {
		/* Metric 0 cannot be beaten: raise the original default temporarily. */
		route4_t raised = orig;
		raised.metric = orig.metric + 100;
		if (route4_replace(&raised) < 0) {
			if (have_server4) route4_del(&srv);
			log_msg(LOG_WARN, "cannot adjust original default route metric");
			return;
		}
		g_routes.orig_modified = 1;
	}
	if (route4_add(&tun) < 0) {
		if (have_server4) route4_del(&srv);
		if (g_routes.orig_modified)
			route4_replace(&orig);
		g_routes.orig_modified = 0;
		log_msg(LOG_WARN, "cannot install default route via VPN gateway");
		return;
	}

	g_routes.orig = orig;
	g_routes.server = srv;
	g_routes.server_route_added = have_server4;
	g_routes.tunnel = tun;
	g_routes.active = 1;
	if (have_server4) {
		char a[64];
		log_msg(LOG_INFO, "routes installed: %s via original gateway, default via %s dev %s",
			fmt_ip4(server4, a, sizeof(a)), cfg->gateway4, cfg->dev);
	} else {
		log_msg(LOG_INFO, "routes installed: default via %s dev %s (IPv6 server path unchanged)",
			cfg->gateway4, cfg->dev);
	}
}

static void restore_routes(void)
{
	if (!g_routes.active)
		return;
	route4_del(&g_routes.tunnel);
	if (g_routes.server_route_added)
		route4_del(&g_routes.server);
	if (g_routes.orig_modified)
		route4_replace(&g_routes.orig);
	g_routes.active = 0;
	log_msg(LOG_INFO, "IPv4 routes restored");
}

/* Same idea for IPv6: keep the server reachable on the old path, then make
 * the tunnel the IPv6 default so global addresses work through the VPN. */
static void setup_routes6(const vpn_config_t *cfg)
{
	if (g_routes.active6 || !cfg->gateway6[0])
		return;

	uint8_t gw6[16], srv6[16];
	if (parse_ip(cfg->gateway6, gw6, 16) != 16) {
		log_msg(LOG_WARN, "bad gateway6 address; not changing IPv6 routes");
		return;
	}
	int have_server6 = (parse_ip(cfg->server, srv6, 16) == 16);
	int tunidx = route_ifindex(cfg->dev);
	if (!tunidx) {
		log_msg(LOG_WARN, "cannot find interface %s; not changing IPv6 routes", cfg->dev);
		return;
	}

	route6_t orig;
	int got = route6_get_default(&orig);
	if (got < 0) {
		log_msg(LOG_WARN, "cannot read IPv6 default route; not changing IPv6 routes");
		return;
	}

	route6_t srv;
	memset(&srv, 0, sizeof(srv));
	if (got == 0 && have_server6) {
		memcpy(srv.dst, srv6, 16);
		srv.prefixlen = 128;
		memcpy(srv.gw, orig.gw, 16);
		srv.oif = orig.oif;
		srv.table = orig.table;
		if (route6_add(&srv) < 0) {
			log_msg(LOG_WARN, "cannot install /128 route to IPv6 server; not changing IPv6 routes");
			return;
		}
	}

	route6_t tun;
	memset(&tun, 0, sizeof(tun));
	memcpy(tun.gw, gw6, 16);
	tun.oif = tunidx;
	tun.table = got == 0 ? orig.table : (int)RT_TABLE_MAIN;
	if (got != 0)
		tun.metric = 1024;          /* match iproute2's default IPv6 metric */
	if (got == 0 && orig.metric > 1) {
		tun.metric = orig.metric - 1;
	} else if (got == 0) {
		route6_t raised = orig;
		raised.metric = orig.metric + 100;
		if (route6_replace(&raised) < 0) {
			if (have_server6 && got == 0) route6_del(&srv);
			log_msg(LOG_WARN, "cannot adjust IPv6 default route metric");
			return;
		}
		g_routes.orig6_modified = 1;
	}
	if (route6_add(&tun) < 0) {
		if (have_server6 && got == 0) route6_del(&srv);
		if (g_routes.orig6_modified)
			route6_replace(&orig);
		g_routes.orig6_modified = 0;
		log_msg(LOG_WARN, "cannot install IPv6 default route via VPN gateway");
		return;
	}

	g_routes.orig6 = orig;
	g_routes.server6 = srv;
	g_routes.server6_route_added = (got == 0 && have_server6);
	g_routes.tunnel6 = tun;
	g_routes.active6 = 1;

	char a[64] = "n/a";
	if (g_routes.server6_route_added)
		fmt_ip6(srv6, a, sizeof(a));
	log_msg(LOG_INFO, "IPv6 routes installed: default via %s dev %s, server %s via original gateway",
			cfg->gateway6, cfg->dev, a);
}

static void restore_routes6(void)
{
	if (!g_routes.active6)
		return;
	route6_del(&g_routes.tunnel6);
	if (g_routes.server6_route_added)
		route6_del(&g_routes.server6);
	if (g_routes.orig6_modified)
		route6_replace(&g_routes.orig6);
	g_routes.active6 = 0;
	log_msg(LOG_INFO, "IPv6 routes restored");
}

static void handle_hello_ack(vpn_config_t *cfg, const vpn_packet_t *p)
{
	if (g_state != ST_HELLO_SENT) {
		log_msg(LOG_DEBUG, "unsolicited HELLO_ACK ignored");
		return;
	}
	if (p->payload_len < sizeof(challenge_payload_t)) {
		log_msg(LOG_WARN, "short HELLO_ACK");
		return;
	}
	challenge_payload_t cp;
	memcpy(&cp, p->payload, sizeof(cp));
	memcpy(g_challenge, cp.challenge, sizeof(g_challenge));
	log_msg(LOG_INFO, "server challenge received, authenticating...");
	send_auth(cfg);
}

static void handle_auth_ok(vpn_config_t *cfg, const vpn_packet_t *p)
{
	if (p->payload_len < sizeof(hello_payload_t) + sizeof(route_payload_t)) {
		log_msg(LOG_WARN, "short AUTH_OK");
		return;
	}
	hello_payload_t ack;
	route_payload_t rp;
	memcpy(&ack, p->payload, sizeof(ack));
	memcpy(&rp, p->payload + sizeof(ack), sizeof(rp));
	apply_assigned(cfg, &ack, &rp);
	if (g_state != ST_CONNECTED) {
		g_state = ST_CONNECTED;
		g_warned_state = ST_CONNECTED;
		g_last_ack = time(NULL);
		log_msg(LOG_INFO, "connected to VPN server (authenticated)");
		setup_routes(cfg);
		setup_routes6(cfg);
	}
}

static void handle_auth_fail(const vpn_config_t *cfg)
{
	if (g_state == ST_AUTH_SENT) {
		log_msg(LOG_ERROR, "authentication failed: check password");
		g_exit_code = 2;
		g_stop = 1;
		return;
	}
	log_msg(LOG_INFO, "server requested re-authentication");
	g_state = ST_INIT;
	send_hello(cfg);
}

/* Returns 0 on success, -1 if the link was closed (TCP EOF/error). */
static int handle_server(vpn_config_t *cfg)
{
	static uint8_t buf[BUF_SIZE];
	size_t len = 0;
	int r = tr_client_recv(&g_tr, &g_tcp, buf, sizeof(buf), &len);
	if (r < 0) return -1;

	vpn_packet_t p;
	if (packet_decode(&cfg->format, buf, len, &p) < 0) {
		log_msg(LOG_DEBUG, "decode failed (%zu bytes)", len);
		return 0;
	}
	switch (p.type) {
	case PKT_DATA:
		if (write(g_tun.fd, p.payload, p.payload_len) < 0)
			log_msg(LOG_ERROR, "TUN write: %s", strerror(errno));
		break;
	case PKT_HELLO_ACK:
		handle_hello_ack(cfg, &p);
		break;
	case PKT_AUTH_OK:
		handle_auth_ok(cfg, &p);
		break;
	case PKT_AUTH_FAIL:
		handle_auth_fail(cfg);
		break;
	case PKT_KA_ACK:
		if (g_state == ST_CONNECTED)
			g_last_ack = time(NULL);
		break;
	default:
		log_msg(LOG_DEBUG, "unhandled packet type %u", p.type);
		break;
	}
	return 0;
}

static void handle_tun(const vpn_config_t *cfg)
{
	static uint8_t buf[BUF_SIZE];
	ssize_t n = read(g_tun.fd, buf, sizeof(buf));
	if (n <= 0) {
		if (n < 0 && errno != EAGAIN) log_msg(LOG_ERROR, "TUN read: %s", strerror(errno));
		return;
	}
	if (g_state != ST_CONNECTED || g_link_down) {
		log_msg(LOG_DEBUG, "not connected, dropping outgoing packet");
		return;
	}
	uint8_t dst[16]; size_t dlen = 0;
	if (ip_dest(buf, (size_t)n, dst, &dlen) <= 0) {
		log_msg(LOG_DEBUG, "non-IP packet from TUN");
		return;
	}
	if (send_packet(cfg, PKT_DATA, buf, (size_t)n, dlen == 16) < 0)
		log_msg(LOG_WARN, "send DATA failed");
}

int main(int argc, char **argv)
{
	const char *conf = (argc > 1) ? argv[1] : "client.conf";
	vpn_config_t cfg;
	config_defaults(&cfg, 0);
	if (config_load(conf, &cfg, 0) < 0) return 1;

	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);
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

	if (open_link(&cfg) < 0) {
		log_msg(LOG_ERROR, "cannot open %s connection to %s:%d", tr_name(type), cfg.server, cfg.port);
		return 1;
	}
	log_msg(LOG_INFO, "connecting to %s:%d/%s (auth %s)", cfg.server, cfg.port, tr_name(type),
		cfg.password[0] ? "enabled" : "disabled");
	log_msg(LOG_INFO, "waiting for server challenge...");
	send_hello(&cfg);

	struct pollfd fds[2];
	int retry_sec = cfg.keepalive > 0 ? cfg.keepalive : 5;
	time_t last_action = time(NULL);
	while (!g_stop) {
		fds[0].fd = g_tun.fd; fds[0].events = POLLIN; fds[0].revents = 0;
		fds[1].fd = g_tr.fd;  fds[1].events = POLLIN; fds[1].revents = 0;
		int rc = poll(fds, 2, 1000);
		if (rc < 0) {
			if (errno == EINTR) continue;
			log_msg(LOG_ERROR, "poll: %s", strerror(errno));
			break;
		}
		if (fds[0].revents & POLLIN) handle_tun(&cfg);
		if (fds[1].revents & (POLLIN | POLLERR | POLLHUP)) {
			if (handle_server(&cfg) < 0 && g_tr.type == TR_TCP)
				g_link_down = 1;
		}

		if (g_link_down) {
			if (open_link(&cfg) == 0) {
				log_msg(LOG_INFO, "TCP connection re-established");
				g_link_down = 0;
				g_state = ST_INIT;
				send_hello(&cfg);
				last_action = time(NULL);
			}
			continue;
		}
		if (time(NULL) - last_action >= retry_sec) {
			if (g_state == ST_CONNECTED) {
				if (cfg.keepalive > 0) {
					send_packet(&cfg, PKT_KEEPALIVE, NULL, 0, 0);
					/* A TCP socket can stay ESTABLISHED after the path or peer
					 * disappears. Require periodic replies, not just successful
					 * writes, and rebuild the connection if they stop coming. */
					if (g_last_ack && time(NULL) - g_last_ack >= retry_sec * 3) {
						log_msg(LOG_WARN,
								"no keepalive reply from server - reconnecting");
						g_link_down = 1;
					}
				}
			} else {
				/* Make a stalled handshake obvious at the default log level. */
				if (g_warned_state != g_state) {
					if (g_state == ST_HELLO_SENT)
						log_msg(LOG_WARN, "no HELLO_ACK from %s:%d/%s - check that the server "
							"is running and that transport/port are identical on both ends",
							cfg.server, cfg.port, tr_name(type));
					else if (g_state == ST_AUTH_SENT)
						log_msg(LOG_WARN, "no AUTH_OK from server - check that the passwords "
							"and [format] settings match");
					g_warned_state = g_state;
				}
				send_hello(&cfg);   /* restart handshake if a packet was lost */
			}
			last_action = time(NULL);
		}
	}

	log_msg(LOG_INFO, "client shutting down");
	restore_routes6();
	restore_routes();
	tr_close(&g_tr);
	tr_tcp_close(&g_tcp);
	tun_close(&g_tun);
	return g_exit_code;
}
