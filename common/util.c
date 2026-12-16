/* util.c - shared helper functions */
#include "util.h"
#include "sha256.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <string.h>
#include <sys/random.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

int g_log_level = LOG_INFO;

void log_msg(int level, const char *fmt, ...)
{
	va_list ap;
	static const char *tag[] = { "ERROR", "WARN ", "INFO ", "DEBUG" };
	if (level > g_log_level)
		return;
	fprintf(stderr, "[%s] ", tag[level]);
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fputc('\n', stderr);
}

void hexdump(const char *title, const void *data, size_t len)
{
	const uint8_t *p = (const uint8_t *)data;
	size_t i, j;
	if (g_log_level < LOG_DEBUG)
		return;
	fprintf(stderr, "[DEBUG] %s (%zu bytes)\n", title, len);
	for (i = 0; i < len; i += 16) {
		fprintf(stderr, "  %04zx  ", i);
		for (j = 0; j < 16; j++) {
			if (i + j < len)
				fprintf(stderr, "%02x ", p[i + j]);
			else
				fprintf(stderr, "   ");
		}
		fprintf(stderr, " |");
		for (j = 0; j < 16 && i + j < len; j++) {
			int c = p[i + j];
			fputc(c >= 32 && c <= 126 ? c : '.', stderr);
		}
		fprintf(stderr, "|\n");
	}
}

int parse_ip(const char *str, void *out, size_t outcap)
{
	if (!str || !out)
		return -1;
	if (strchr(str, ':')) {
		struct in6_addr a6;
		if (outcap < 16 || inet_pton(AF_INET6, str, &a6) != 1)
			return -1;
		memcpy(out, &a6, 16);
		return 16;
	} else {
		struct in_addr a4;
		if (outcap < 4 || inet_pton(AF_INET, str, &a4) != 1)
			return -1;
		memcpy(out, &a4, 4);
		return 4;
	}
}

const char *fmt_ip4(uint32_t addr, char *buf, size_t cap)
{
	struct in_addr a;
	a.s_addr = addr;
	if (!inet_ntop(AF_INET, &a, buf, cap))
		snprintf(buf, cap, "?");
	return buf;
}

const char *fmt_ip6(const uint8_t addr[16], char *buf, size_t cap)
{
	if (!inet_ntop(AF_INET6, addr, buf, cap))
		snprintf(buf, cap, "?");
	return buf;
}

int ip_dest(const uint8_t *pkt, size_t len, uint8_t *out, size_t *outlen)
{
	if (!pkt || !out || !outlen)
		return -1;
	if (len < 1)
		return -1;
	int ver = pkt[0] >> 4;
	if (ver == 4) {
		if (len < 20)
			return -1;
		memcpy(out, pkt + 16, 4);
		*outlen = 4;
		return 4;
	} else if (ver == 6) {
		if (len < 40)
			return -1;
		memcpy(out, pkt + 24, 16);
		*outlen = 16;
		return 16;
	}
	return 0;
}

uint64_t now_ms(void)
{
	struct timeval tv;
	gettimeofday(&tv, NULL);
	return (uint64_t)tv.tv_sec * 1000ULL + (uint64_t)tv.tv_usec / 1000ULL;
}

void auth_hash(const char *password, const uint8_t *challenge, size_t clen,
			   uint8_t out[32])
{
	uint8_t buf[256];
	size_t plen = password ? strlen(password) : 0;
	if (plen > sizeof(buf) - 32) plen = sizeof(buf) - 32;
	memcpy(buf, password, plen);
	memcpy(buf + plen, challenge, clen);
	sha256(buf, plen + clen, out);
}

int digest_eq(const uint8_t a[32], const uint8_t b[32])
{
	uint8_t diff = 0;
	for (int i = 0; i < 32; i++)
		diff |= (uint8_t)(a[i] ^ b[i]);
	return diff == 0;
}

int random_bytes(uint8_t *out, size_t n)
{
	ssize_t got = getrandom(out, n, 0);
	if (got == (ssize_t)n)
		return 0;
	int fd = open("/dev/urandom", O_RDONLY);
	if (fd >= 0) {
		size_t done = 0;
		while (done < n) {
			ssize_t r = read(fd, out + done, n - done);
			if (r <= 0) break;
			done += (size_t)r;
		}
		close(fd);
		if (done == n)
			return 0;
	}
	/* Last-resort mix; never used on a normal Linux system. */
	uint64_t s = (uint64_t)time(NULL) ^ ((uint64_t)getpid() << 32);
	for (size_t i = 0; i < n; i++) {
		s = s * 6364136223846793005ULL + 1442695040888963407ULL;
		out[i] = (uint8_t)(s >> 33);
	}
	return 0;
}
