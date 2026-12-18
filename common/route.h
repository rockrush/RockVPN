/* IPv4/IPv6 route management via rtnetlink (no external tools) */
#ifndef RVPN_ROUTE_H
#define RVPN_ROUTE_H

#include <stdint.h>

typedef struct {
	uint32_t dst;		/* network byte order */
	int		 prefixlen;
	uint32_t gw;		 /* network byte order; 0 = on-link */
	int		 oif;		/* interface index */
	uint32_t metric;
	int		 table;
} route4_t;

typedef struct {
	uint8_t  dst[16];	/* network byte order */
	int		 prefixlen;
	uint8_t  gw[16];	 /* all-zero = on-link */
	int		 oif;
	uint32_t metric;
	int		 table;
} route6_t;

/* Find the current default route. Returns 0 = found, 1 = none, -1 = error. */
int  route4_get_default(route4_t *out);
int  route6_get_default(route6_t *out);
int  route4_add(const route4_t *r);
int  route4_del(const route4_t *r);
int  route4_replace(const route4_t *r);
int  route6_add(const route6_t *r);
int  route6_del(const route6_t *r);
int  route6_replace(const route6_t *r);
int  route_ifindex(const char *name);

#endif
