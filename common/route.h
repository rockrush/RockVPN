/* IPv4 route management via rtnetlink (no external tools) */
#ifndef RVPN_ROUTE_H
#define RVPN_ROUTE_H

#include <stdint.h>

typedef struct {
	uint32_t dst;		/* network byte order */
	int	  prefixlen;
	uint32_t gw;		 /* network byte order; 0 = on-link */
	int	  oif;		/* interface index */
	uint32_t metric;
	int	  table;
} route4_t;

/* Find the current IPv4 default route. Returns 0 = found, 1 = none, -1 = error. */
int  route4_get_default(route4_t *out);
int  route4_add(const route4_t *r);
int  route4_del(const route4_t *r);
/* Replace (create or update) a route - used to restore a modified default. */
int  route4_replace(const route4_t *r);
int  route4_ifindex(const char *name);

#endif
