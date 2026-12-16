/* TUN (layer-3) device helpers */
#ifndef RVPN_TUN_H
#define RVPN_TUN_H

#include <stdint.h>

typedef struct {
	int  fd;
	char name[16];   /* IFNAMSIZ */
} tun_dev_t;

/* Create a TUN device (IFF_TUN|IFF_NO_PI). name may be a template like "tun%d";
 * the resolved name is written back into dev->name. */
int tun_open(tun_dev_t *dev, const char *name_template);

int tun_set_ipv4(tun_dev_t *dev, uint32_t addr, uint32_t netmask);
int tun_set_ipv6(tun_dev_t *dev, const uint8_t addr[16], int prefix_len);
int tun_set_mtu(tun_dev_t *dev, int mtu);
int tun_set_up(tun_dev_t *dev);
int tun_get_mtu(tun_dev_t *dev);
void tun_close(tun_dev_t *dev);

#endif
