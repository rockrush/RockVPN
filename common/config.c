/* config.c - key=value parser with a [format] section */
#include "config.h"
#include "util.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

static int prefix_from_netmask(const char *mask)
{
	struct in_addr a;
	if (inet_pton(AF_INET, mask, &a) != 1)
		return -1;
	uint32_t m = ntohl(a.s_addr);
	int p = 0;
	while (m & 0x80000000u) { p++; m <<= 1; }
	return p;
}

void config_defaults(vpn_config_t *c, int is_server)
{
	memset(c, 0, sizeof(*c));
	strncpy(c->dev, "rvpn", sizeof(c->dev) - 1);
	strncpy(c->transport, "udp", sizeof(c->transport) - 1);
	strncpy(c->local, "0.0.0.0", sizeof(c->local) - 1);
	strncpy(c->server, "127.0.0.1", sizeof(c->server) - 1);
	c->port = 1194;
	c->mtu = 1400;
	c->log_level = LOG_INFO;
	strncpy(c->addr4, is_server ? "10.8.0.1" : "10.8.0.2", sizeof(c->addr4) - 1);
	strncpy(c->netmask4, "255.255.255.0", sizeof(c->netmask4) - 1);
	c->prefix4 = 24;
	strncpy(c->addr6, is_server ? "fd00:5256:504e::1" : "fd00:5256:504e::2", sizeof(c->addr6) - 1);
	c->prefix6 = 64;
	strncpy(c->pool_start, "10.8.0.2", sizeof(c->pool_start) - 1);
	strncpy(c->pool_end, "10.8.0.254", sizeof(c->pool_end) - 1);
	strncpy(c->gateway4, "10.8.0.1", sizeof(c->gateway4) - 1);
	strncpy(c->gateway6, "fd00:5256:504e::1", sizeof(c->gateway6) - 1);
	c->keepalive = 10;
	format_default(&c->format);
}

static char *trim(char *s)
{
	while (*s && isspace((unsigned char)*s)) s++;
	char *e = s + strlen(s);
	while (e > s && isspace((unsigned char)e[-1])) *--e = '\0';
	return s;
}

static int set_bool(const char *v)
{
	return !strcasecmp(v, "yes") || !strcasecmp(v, "true") ||
		   !strcasecmp(v, "on") || !strcmp(v, "1");
}

int config_load(const char *path, vpn_config_t *c, int is_server)
{
	(void)is_server;
	FILE *fp = fopen(path, "r");
	if (!fp) {
		log_msg(LOG_ERROR, "cannot open config %s: %s", path, strerror(errno));
		return -1;
	}
	char line[512], section[32] = "";
	int lineno = 0;
	while (fgets(line, sizeof(line), fp)) {
		lineno++;
		char *p = trim(line);
		if (!*p || *p == '#' || *p == ';') continue;
		if (*p == '[') {
			char *end = strchr(p, ']');
			if (!end) { log_msg(LOG_ERROR, "%s:%d: bad section", path, lineno); continue; }
			*end = '\0';
			strncpy(section, p + 1, sizeof(section) - 1);
			section[sizeof(section) - 1] = '\0';
			continue;
		}
		char *eq = strchr(p, '=');
		if (!eq) { log_msg(LOG_WARN, "%s:%d: ignoring line", path, lineno); continue; }
		*eq = '\0';
		char *key = trim(p);
		char *val = trim(eq + 1);
		/* Strip trailing inline comments ("key = value # comment"). */
		for (char *q = val; *q; q++) {
			if ((*q == '#' || *q == ';') && q > val && isspace((unsigned char)q[-1])) {
				*q = '\0';
				val = trim(val);
				break;
			}
		}
		if (!*key || !*val) continue;

		if (!strcmp(section, "format")) {
			packet_format_t *f = &c->format;
			if (!strcmp(key, "magic")) {
				size_t n = strlen(val);
				if (n > RVPN_MAGIC_MAX) n = RVPN_MAGIC_MAX;
				memset(f->magic, 0, sizeof(f->magic));
				memcpy(f->magic, val, n);
				f->magic_len = n;
			} else if (!strcmp(key, "version")) {
				f->version = (uint8_t)atoi(val);
			} else if (!strcmp(key, "use_session")) {
				f->use_session = set_bool(val);
			} else if (!strcmp(key, "use_seq")) {
				f->use_seq = set_bool(val);
			} else if (!strcmp(key, "use_ts")) {
				f->use_ts = set_bool(val);
			} else if (!strcmp(key, "use_payload_len")) {
				f->use_payload_len = set_bool(val);
			} else if (!strcmp(key, "little_endian")) {
				f->little_endian = set_bool(val);
			} else {
				log_msg(LOG_WARN, "%s:%d: unknown format key '%s'", path, lineno, key);
			}
			continue;
		}

		if (!strcmp(key, "dev")) strncpy(c->dev, val, sizeof(c->dev) - 1);
		else if (!strcmp(key, "transport")) strncpy(c->transport, val, sizeof(c->transport) - 1);
		else if (!strcmp(key, "local")) strncpy(c->local, val, sizeof(c->local) - 1);
		else if (!strcmp(key, "server")) strncpy(c->server, val, sizeof(c->server) - 1);
		else if (!strcmp(key, "port")) c->port = atoi(val);
		else if (!strcmp(key, "mtu")) c->mtu = atoi(val);
		else if (!strcmp(key, "log_level")) c->log_level = atoi(val);
		else if (!strcmp(key, "addr")) strncpy(c->addr4, val, sizeof(c->addr4) - 1);
		else if (!strcmp(key, "netmask")) {
			strncpy(c->netmask4, val, sizeof(c->netmask4) - 1);
			c->prefix4 = prefix_from_netmask(val);
		}
		else if (!strcmp(key, "addr6")) strncpy(c->addr6, val, sizeof(c->addr6) - 1);
		else if (!strcmp(key, "prefix6")) c->prefix6 = atoi(val);
		else if (!strcmp(key, "pool_start")) strncpy(c->pool_start, val, sizeof(c->pool_start) - 1);
		else if (!strcmp(key, "pool_end")) strncpy(c->pool_end, val, sizeof(c->pool_end) - 1);
		else if (!strcmp(key, "keepalive")) c->keepalive = atoi(val);
		else if (!strcmp(key, "password")) strncpy(c->password, val, sizeof(c->password) - 1);
		else if (!strcmp(key, "gateway4")) strncpy(c->gateway4, val, sizeof(c->gateway4) - 1);
		else if (!strcmp(key, "gateway6")) strncpy(c->gateway6, val, sizeof(c->gateway6) - 1);
		else if (!strcmp(key, "compress")) c->compress = set_bool(val);
		else log_msg(LOG_WARN, "%s:%d: unknown key '%s'", path, lineno, key);
	}
	fclose(fp);

	if (c->mtu < 576 || c->mtu > 65507) {
		log_msg(LOG_ERROR, "invalid mtu %d", c->mtu);
		return -1;
	}
	if (strcmp(c->transport, "udp") && strcmp(c->transport, "tcp")) {
		log_msg(LOG_ERROR, "invalid transport '%s' (use udp or tcp)", c->transport);
		return -1;
	}
	g_log_level = c->log_level;
	return 0;
}
