/* route.c - IPv4/IPv6 route management via rtnetlink */
#define _GNU_SOURCE
#include "route.h"
#include "util.h"

#include <errno.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static void add_attr(uint8_t *buf, size_t *off, uint16_t type,
                     const void *data, uint16_t len)
{
	struct rtattr rta;
	memset(&rta, 0, sizeof(rta));
	rta.rta_type = type;
	rta.rta_len = (uint16_t)RTA_LENGTH(len);
	memcpy(buf + *off, &rta, sizeof(rta));
	memcpy(buf + *off + RTA_LENGTH(0), data, len);
	*off += RTA_ALIGN(rta.rta_len);
}

static int nl_talk(uint8_t *req, size_t reqlen,
				   uint8_t *reply, size_t cap, size_t *outlen)
{
	int fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
	if (fd < 0) { log_msg(LOG_ERROR, "netlink socket: %s", strerror(errno)); return -1; }
	if (send(fd, req, reqlen, 0) != (ssize_t)reqlen) {
		log_msg(LOG_ERROR, "netlink send: %s", strerror(errno));
		close(fd);
		return -1;
	}
	ssize_t n = recv(fd, reply, cap, 0);
	close(fd);
	if (n <= 0) {
		log_msg(LOG_ERROR, "netlink recv: %s", strerror(errno));
		return -1;
	}
	size_t rem = (size_t)n;
	for (struct nlmsghdr *h = (struct nlmsghdr *)reply;
		 NLMSG_OK(h, rem); h = NLMSG_NEXT(h, rem)) {
		if (h->nlmsg_type == NLMSG_ERROR) {
			struct nlmsgerr *e = NLMSG_DATA(h);
			if (e->error != 0) {
				log_msg(LOG_DEBUG, "netlink route: %s", strerror(-e->error));
				return -1;
			}
		}
	}
	*outlen = (size_t)n;
	return 0;
}

static size_t build_msg(uint8_t *buf, uint16_t type, uint16_t flags,
						int family, const void *dst, int dstlen,
						const void *gw, int gwlen, int oif,
						uint32_t metric, int table)
{
	struct nlmsghdr nlh;
	struct rtmsg rtm;
	memset(&nlh, 0, sizeof(nlh));
	memset(&rtm, 0, sizeof(rtm));
	nlh.nlmsg_type = type;
	nlh.nlmsg_flags = flags;
	nlh.nlmsg_len = NLMSG_LENGTH(sizeof(struct rtmsg));

	rtm.rtm_family = (unsigned char)family;
	rtm.rtm_dst_len = (unsigned char)dstlen;
	rtm.rtm_table = (unsigned char)table;
	rtm.rtm_protocol = RTPROT_BOOT;
	rtm.rtm_scope = gw ? RT_SCOPE_UNIVERSE : RT_SCOPE_LINK;
	rtm.rtm_type = RTN_UNICAST;

	memcpy(buf, &nlh, sizeof(nlh));
	memcpy(buf + NLMSG_HDRLEN, &rtm, sizeof(rtm));
	size_t off = NLMSG_LENGTH(sizeof(struct rtmsg));

	if (dstlen) add_attr(buf, &off, RTA_DST, dst, (uint16_t)dstlen);
	if (gwlen)  add_attr(buf, &off, RTA_GATEWAY, gw, (uint16_t)gwlen);
	if (oif)    add_attr(buf, &off, RTA_OIF, &oif, 4);
	/* A zero metric is the default; sending it explicitly makes IPv6 reject
	 * the route with EINVAL on some kernels. */
	if (metric)
		add_attr(buf, &off, RTA_PRIORITY, &metric, 4);
	if (table != RT_TABLE_MAIN)
		add_attr(buf, &off, RTA_TABLE, &table, 4);

	((struct nlmsghdr *)buf)->nlmsg_len = (uint32_t)off;
	return off;
}

static int route_op(uint16_t type, int family, const void *dst, int dstlen,
					const void *gw, int gwlen, int oif,
					uint32_t metric, int table, uint16_t flags)
{
	uint8_t req[512], reply[4096];
	size_t rlen = 0;
	size_t len = build_msg(req, type, flags, family, dst, dstlen,
	                       gw, gwlen, oif, metric, table);
	return nl_talk(req, len, reply, sizeof(reply), &rlen);
}

/* ---- IPv4 ---- */
int route4_add(const route4_t *r)
{
	return route_op(RTM_NEWROUTE, AF_INET, &r->dst, r->prefixlen, &r->gw, r->gw ? 4 : 0,
	                r->oif, r->metric, r->table,
	                NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL);
}

int route4_replace(const route4_t *r)
{
	return route_op(RTM_NEWROUTE, AF_INET, &r->dst, r->prefixlen, &r->gw, r->gw ? 4 : 0,
	                r->oif, r->metric, r->table,
	                NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE);
}

int route4_del(const route4_t *r)
{
	return route_op(RTM_DELROUTE, AF_INET, &r->dst, r->prefixlen, &r->gw, r->gw ? 4 : 0,
	                r->oif, r->metric, r->table, NLM_F_REQUEST | NLM_F_ACK);
}

/* ---- IPv6 ---- */
int route6_add(const route6_t *r)
{
	int has_gw = 0;
	for (int i = 0; i < 16; i++) if (r->gw[i]) { has_gw = 1; break; }
	return route_op(RTM_NEWROUTE, AF_INET6, r->dst, r->prefixlen, r->gw, has_gw ? 16 : 0,
	                r->oif, r->metric, r->table,
	                NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL);
}

int route6_replace(const route6_t *r)
{
	int has_gw = 0;
	for (int i = 0; i < 16; i++) if (r->gw[i]) { has_gw = 1; break; }
	return route_op(RTM_NEWROUTE, AF_INET6, r->dst, r->prefixlen, r->gw, has_gw ? 16 : 0,
	                r->oif, r->metric, r->table,
	                NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE);
}

int route6_del(const route6_t *r)
{
	int has_gw = 0;
	for (int i = 0; i < 16; i++) if (r->gw[i]) { has_gw = 1; break; }
	return route_op(RTM_DELROUTE, AF_INET6, r->dst, r->prefixlen, r->gw, has_gw ? 16 : 0,
	                r->oif, r->metric, r->table, NLM_F_REQUEST | NLM_F_ACK);
}

int route_ifindex(const char *name)
{
	return name ? (int)if_nametoindex(name) : 0;
}

/* ---- default route discovery ---- */
static int dump_default(int family, uint8_t *reply, size_t cap, size_t *rlen)
{
	struct {
		struct nlmsghdr nlh;
		struct rtmsg rtm;
	} q;
	memset(&q, 0, sizeof(q));
	q.nlh.nlmsg_len = NLMSG_LENGTH(sizeof(struct rtmsg));
	q.nlh.nlmsg_type = RTM_GETROUTE;
	q.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
	q.rtm.rtm_family = (unsigned char)family;
	return nl_talk((uint8_t *)&q, q.nlh.nlmsg_len, reply, cap, rlen);
}

int route4_get_default(route4_t *out)
{
	uint8_t reply[32768];
	size_t rlen = 0;
	if (dump_default(AF_INET, reply, sizeof(reply), &rlen) < 0) return -1;

	int found = 0;
	route4_t best;
	memset(&best, 0, sizeof(best));
	best.metric = UINT32_MAX;

	size_t rem = rlen;
	for (struct nlmsghdr *h = (struct nlmsghdr *)reply;
		 NLMSG_OK(h, rem); h = NLMSG_NEXT(h, rem)) {
		if (h->nlmsg_type != RTM_NEWROUTE) continue;
		struct rtmsg *rtm = NLMSG_DATA(h);
		if (rtm->rtm_dst_len != 0 || rtm->rtm_type != RTN_UNICAST) continue;

		route4_t c;
		memset(&c, 0, sizeof(c));
		c.table = rtm->rtm_table;
		size_t alen = RTM_PAYLOAD(h);
		for (struct rtattr *a = RTM_RTA(rtm); RTA_OK(a, alen); a = RTA_NEXT(a, alen)) {
			switch (a->rta_type) {
			case RTA_GATEWAY: if (RTA_PAYLOAD(a) == 4) memcpy(&c.gw, RTA_DATA(a), 4); break;
			case RTA_OIF:     if (RTA_PAYLOAD(a) == 4) memcpy(&c.oif, RTA_DATA(a), 4); break;
			case RTA_PRIORITY: if (RTA_PAYLOAD(a) == 4) memcpy(&c.metric, RTA_DATA(a), 4); break;
			case RTA_TABLE:   if (RTA_PAYLOAD(a) == 4) memcpy(&c.table, RTA_DATA(a), 4); break;
			default: break;
			}
		}
		if (!c.gw || !c.oif) continue;
		if (!found || c.metric < best.metric) { best = c; found = 1; }
	}
	if (!found) return 1;
	*out = best;
	return 0;
}

int route6_get_default(route6_t *out)
{
	uint8_t reply[32768];
	size_t rlen = 0;
	if (dump_default(AF_INET6, reply, sizeof(reply), &rlen) < 0) return -1;

	int found = 0;
	route6_t best;
	memset(&best, 0, sizeof(best));
	best.metric = UINT32_MAX;

	size_t rem = rlen;
	for (struct nlmsghdr *h = (struct nlmsghdr *)reply;
		 NLMSG_OK(h, rem); h = NLMSG_NEXT(h, rem)) {
		if (h->nlmsg_type != RTM_NEWROUTE) continue;
		struct rtmsg *rtm = NLMSG_DATA(h);
		if (rtm->rtm_dst_len != 0 || rtm->rtm_type != RTN_UNICAST) continue;

		route6_t c;
		memset(&c, 0, sizeof(c));
		c.table = rtm->rtm_table;
		int has_gw = 0;
		size_t alen = RTM_PAYLOAD(h);
		for (struct rtattr *a = RTM_RTA(rtm); RTA_OK(a, alen); a = RTA_NEXT(a, alen)) {
			switch (a->rta_type) {
			case RTA_GATEWAY:
				if (RTA_PAYLOAD(a) == 16) { memcpy(c.gw, RTA_DATA(a), 16); has_gw = 1; }
				break;
			case RTA_OIF:     if (RTA_PAYLOAD(a) == 4) memcpy(&c.oif, RTA_DATA(a), 4); break;
			case RTA_PRIORITY: if (RTA_PAYLOAD(a) == 4) memcpy(&c.metric, RTA_DATA(a), 4); break;
			case RTA_TABLE:   if (RTA_PAYLOAD(a) == 4) memcpy(&c.table, RTA_DATA(a), 4); break;
			default: break;
			}
		}
		if (!has_gw || !c.oif) continue;
		if (!found || c.metric < best.metric) { best = c; found = 1; }
	}
	if (!found) return 1;
	*out = best;
	return 0;
}
