/* simple key=value config file parser */
#ifndef RVPN_CONFIG_H
#define RVPN_CONFIG_H

#include "packet.h"

typedef struct {
	char dev[32];
	char transport[16];	/* "udp" (default) or "tcp" */
	char local[64];		/* server: bind address */
	char server[64];	/* client: server address */
	int  port;
	int  mtu;
	int  log_level;

	char addr4[64];		/* virtual IPv4 of this host */
	char netmask4[64];	/* IPv4 netmask */
	int  prefix4;		/* IPv4 prefix length (derived from netmask) */
	char addr6[64];		/* virtual IPv6 of this host */
	int  prefix6;		/* IPv6 prefix length */

	char pool_start[64];	/* server: IPv4 pool start */
	char pool_end[64];	/* server: IPv4 pool end */
	int  keepalive;		/* client: keepalive interval (s), 0 = off */
	char password[128];	/* shared secret; empty on server disables auth */
	int	 compress;	/* try LZ4 on outgoing payloads (0/1) */
	char gateway4[64];	/* client: VPN gateway used as IPv4 default route */
	char gateway6[64];	/* client: VPN gateway used as IPv6 default route */

	packet_format_t format;
} vpn_config_t;

void config_defaults(vpn_config_t *c, int is_server);
/* Returns 0 on success, -1 on error (message logged). */
int  config_load(const char *path, vpn_config_t *c, int is_server);

#endif
