/* small helpers shared by client and server */
#ifndef RVPN_UTIL_H
#define RVPN_UTIL_H

#include <stdint.h>
#include <stdio.h>

/* log levels */
enum { LOG_ERROR = 0, LOG_WARN = 1, LOG_INFO = 2, LOG_DEBUG = 3 };

extern int g_log_level;

void log_msg(int level, const char *fmt, ...);
void hexdump(const char *title, const void *data, size_t len);

/* parse "1.2.3.4" or "fd00::1" into network-byte-order buffers.
 * Returns 4 for IPv4, 16 for IPv6, or -1 on error. */
int parse_ip(const char *str, void *out, size_t outcap);
const char *fmt_ip4(uint32_t addr, char *buf, size_t cap);
const char *fmt_ip6(const uint8_t addr[16], char *buf, size_t cap);

/* Extract destination address from a raw IP packet.
 * Returns 4 / 16 on success, 0 if not a valid IP packet, -1 if truncated. */
int ip_dest(const uint8_t *pkt, size_t len, uint8_t *out, size_t *outlen);

uint64_t now_ms(void);

/* Authentication helpers: response = SHA256(password || challenge). */
void auth_hash(const char *password, const uint8_t *challenge, size_t clen, uint8_t out[32]);
/* Constant-time equality for 32-byte digests. Returns 1 if equal. */
int digest_eq(const uint8_t a[32], const uint8_t b[32]);
/* Fill buffer with random bytes (getrandom with /dev/urandom fallback). */
int random_bytes(uint8_t *out, size_t n);

#endif
