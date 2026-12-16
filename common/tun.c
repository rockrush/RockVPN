/* tun.c - TUN device creation and configuration via ioctl */
#include "tun.h"
#include "util.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if.h>
#include <linux/if_tun.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if_arp.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

int tun_open(tun_dev_t *dev, const char *tmpl)
{
	struct ifreq ifr;
	int fd;

	fd = open("/dev/net/tun", O_RDWR);
	if (fd < 0) {
		log_msg(LOG_ERROR, "open /dev/net/tun: %s", strerror(errno));
		return -1;
	}
	memset(&ifr, 0, sizeof(ifr));
	ifr.ifr_flags = IFF_TUN | IFF_NO_PI; /* raw IP packets, no 4-byte PI header */
	if (tmpl && *tmpl)
		strncpy(ifr.ifr_name, tmpl, IFNAMSIZ - 1);
	if (ioctl(fd, TUNSETIFF, (void *)&ifr) < 0) {
		log_msg(LOG_ERROR, "TUNSETIFF: %s", strerror(errno));
		close(fd);
		return -1;
	}
	/* Non-persistent: closing the fd removes the interface. Also clears the
	 * flag if we happened to attach to a stale device from an older run. */
	ioctl(fd, TUNSETPERSIST, 0);

	dev->fd = fd;
	strncpy(dev->name, ifr.ifr_name, sizeof(dev->name) - 1);
	dev->name[sizeof(dev->name) - 1] = '\0';
	log_msg(LOG_INFO, "opened TUN device %s", dev->name);
	return 0;
}

/* Helper socket for interface ioctls */
static int ctl_sock(void)
{
	return socket(AF_INET, SOCK_DGRAM, 0);
}

int tun_set_ipv4(tun_dev_t *dev, uint32_t addr, uint32_t netmask)
{
	struct ifreq ifr;
	int s = ctl_sock(), rc = -1;
	if (s < 0) return -1;
	memset(&ifr, 0, sizeof(ifr));
	snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", dev->name);

	struct sockaddr_in *sa = (struct sockaddr_in *)&ifr.ifr_addr;
	sa->sin_family = AF_INET;
	sa->sin_addr.s_addr = addr;
	if (ioctl(s, SIOCSIFADDR, &ifr) < 0) { log_msg(LOG_ERROR, "SIOCSIFADDR: %s", strerror(errno)); goto out; }
	sa = (struct sockaddr_in *)&ifr.ifr_netmask;
	sa->sin_family = AF_INET;
	sa->sin_addr.s_addr = netmask;
	if (ioctl(s, SIOCSIFNETMASK, &ifr) < 0) { log_msg(LOG_ERROR, "SIOCSIFNETMASK: %s", strerror(errno)); goto out; }
	rc = 0;
out:
	close(s);
	return rc;
}

/* ioctl cannot set an IPv6 prefix length; use rtnetlink RTM_NEWADDR. */
int tun_set_ipv6(tun_dev_t *dev, const uint8_t addr[16], int prefix_len)
{
	struct {
		struct nlmsghdr nlh;
		struct ifaddrmsg ifa;
		struct rtattr rta;
		unsigned char data[16];
	} req;
	int s = ctl_sock(), nl, rc = -1;
	if (s < 0) return -1;

	struct ifreq ifr;
	memset(&ifr, 0, sizeof(ifr));
	snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", dev->name);
	if (ioctl(s, SIOCGIFINDEX, &ifr) < 0) {
		log_msg(LOG_ERROR, "SIOCGIFINDEX: %s", strerror(errno));
		goto out;
	}
	int ifindex = ifr.ifr_ifindex;
	close(s);
	s = -1;

	nl = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
	if (nl < 0) {
		log_msg(LOG_ERROR, "netlink socket: %s", strerror(errno));
		goto out;
	}
	memset(&req, 0, sizeof(req));
	req.nlh.nlmsg_len   = NLMSG_LENGTH(sizeof(struct ifaddrmsg)) + RTA_LENGTH(16);
	req.nlh.nlmsg_type  = RTM_NEWADDR;
	req.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_CREATE | NLM_F_REPLACE | NLM_F_ACK;
	req.nlh.nlmsg_seq   = 1;
	req.ifa.ifa_family	= AF_INET6;
	req.ifa.ifa_prefixlen = (unsigned char)prefix_len;
	req.ifa.ifa_flags	 = IFA_F_PERMANENT;
	req.ifa.ifa_scope	 = RT_SCOPE_UNIVERSE;
	req.ifa.ifa_index	 = (unsigned int)ifindex;
	req.rta.rta_type	  = IFA_LOCAL;
	req.rta.rta_len	   = RTA_LENGTH(16);
	memcpy(RTA_DATA(&req.rta), addr, 16);

	if (send(nl, &req, req.nlh.nlmsg_len, 0) < 0) {
		log_msg(LOG_ERROR, "netlink send: %s", strerror(errno));
		close(nl);
		goto out;
	}
	{
		char buf[4096];
		ssize_t n = recv(nl, buf, sizeof(buf), 0);
		if (n <= 0) {
			log_msg(LOG_ERROR, "netlink recv: %s", strerror(errno));
		} else {
			size_t rem = (size_t)n;
			for (struct nlmsghdr *h = (struct nlmsghdr *)buf;
				 NLMSG_OK(h, rem); h = NLMSG_NEXT(h, rem)) {
				if (h->nlmsg_type == NLMSG_ERROR) {
					struct nlmsgerr *e = NLMSG_DATA(h);
					if (e->error != 0) {
						log_msg(LOG_ERROR, "RTM_NEWADDR: %s", strerror(-e->error));
						close(nl);
						goto out;
					}
				}
			}
			rc = 0;
		}
	}
	close(nl);
out:
	if (s >= 0) close(s);
	return rc;
}

int tun_set_mtu(tun_dev_t *dev, int mtu)
{
	struct ifreq ifr;
	int s = ctl_sock(), rc = -1;
	if (s < 0) return -1;
	memset(&ifr, 0, sizeof(ifr));
	snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", dev->name);
	ifr.ifr_mtu = mtu;
	if (ioctl(s, SIOCSIFMTU, &ifr) < 0) { log_msg(LOG_ERROR, "SIOCSIFMTU: %s", strerror(errno)); goto out; }
	rc = 0;
out:
	close(s);
	return rc;
}

int tun_get_mtu(tun_dev_t *dev)
{
	struct ifreq ifr;
	int s = ctl_sock(), mtu = -1;
	if (s < 0) return -1;
	memset(&ifr, 0, sizeof(ifr));
	snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", dev->name);
	if (ioctl(s, SIOCGIFMTU, &ifr) == 0)
		mtu = ifr.ifr_mtu;
	close(s);
	return mtu;
}

int tun_set_up(tun_dev_t *dev)
{
	struct ifreq ifr;
	int s = ctl_sock(), rc = -1;
	if (s < 0) return -1;
	memset(&ifr, 0, sizeof(ifr));
	snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", dev->name);
	if (ioctl(s, SIOCGIFFLAGS, &ifr) < 0) { log_msg(LOG_ERROR, "SIOCGIFFLAGS: %s", strerror(errno)); goto out; }
	ifr.ifr_flags |= IFF_UP | IFF_RUNNING;
	if (ioctl(s, SIOCSIFFLAGS, &ifr) < 0) { log_msg(LOG_ERROR, "SIOCSIFFLAGS: %s", strerror(errno)); goto out; }
	rc = 0;
out:
	close(s);
	return rc;
}

void tun_close(tun_dev_t *dev)
{
	if (dev->fd >= 0) {
		/* Belt and braces: ensure the device is destroyed with the fd even if
		 * it was created persistent by an older version of this program. */
		if (ioctl(dev->fd, TUNSETPERSIST, 0) < 0)
			log_msg(LOG_DEBUG, "TUNSETPERSIST(0): %s", strerror(errno));
		close(dev->fd);
		dev->fd = -1;
		log_msg(LOG_INFO, "TUN device %s removed", dev->name);
	}
}
