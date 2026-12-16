/* Unit tests for packet format, config parser and authentication (no root). */
#include "packet.h"
#include "config.h"
#include "util.h"
#include "sha256.h"
#include "transport.h"

#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static void to_hex(const uint8_t *b, size_t n, char *out)
{
	static const char h[] = "0123456789abcdef";
	for (size_t i = 0; i < n; i++) {
		out[2*i]	 = h[b[i] >> 4];
		out[2*i + 1] = h[b[i] & 15];
	}
	out[2*n] = '\0';
}

static void expect_sha(const char *input, const char *expected)
{
	uint8_t d[32];
	char hex[65];
	sha256(input, strlen(input), d);
	to_hex(d, 32, hex);
	assert(strcmp(hex, expected) == 0);
}

static void roundtrip(const packet_format_t *f, const uint8_t *payload, size_t plen)
{
	uint8_t buf[4096];
	vpn_packet_t in, out;
	memset(&in, 0, sizeof(in));
	in.type = PKT_DATA;
	in.session_id = 0x11223344u;
	in.seq = 0xdeadbeefu;
	in.ts = 0x0102030405060708ULL;
	in.is_ipv6 = (plen && payload[0] >> 4 == 6);
	in.payload = (uint8_t *)payload;
	in.payload_len = plen;

	size_t len = 0;
	assert(packet_encode(f, &in, buf, sizeof(buf), &len) == 0);
	assert(len == format_hdr_len(f, format_flags(f) | (in.is_ipv6 ? FLAG_IPV6 : 0)) + plen);
	memset(&out, 0, sizeof(out));
	assert(packet_decode(f, buf, len, &out) == 0);
	assert(out.type == in.type);
	assert(out.payload_len == plen);
	assert(memcmp(out.payload, payload, plen) == 0);
	assert(!!(out.is_ipv6) == !!in.is_ipv6);
	if (f->use_session) assert(out.session_id == in.session_id);
	if (f->use_seq)	 assert(out.seq == in.seq);
	if (f->use_ts)	  assert(out.ts == in.ts);
}

static void test_compression(void)
{
	packet_format_t f;
	format_default(&f);
	uint8_t src[2000], enc0[8192], enc1[8192];
	for (size_t i = 0; i < sizeof(src); i++) src[i] = (uint8_t)(i % 7);

	vpn_packet_t p;
	memset(&p, 0, sizeof(p));
	p.type = PKT_DATA;
	p.payload = src;
	p.payload_len = sizeof(src);

	size_t l0 = 0, l1 = 0;
	p.compressed = 0;
	assert(packet_encode(&f, &p, enc0, sizeof(enc0), &l0) == 0);
	p.compressed = 1;
	assert(packet_encode(&f, &p, enc1, sizeof(enc1), &l1) == 0);
	assert(l1 < l0);					   /* repetitive data compresses well */

	vpn_packet_t out;
	memset(&out, 0, sizeof(out));
	assert(packet_decode(&f, enc1, l1, &out) == 0);
	assert(out.compressed == 1);
	assert(out.payload_len == sizeof(src));
	assert(memcmp(out.payload, src, sizeof(src)) == 0);

	/* The flag is per-packet: decoding does not depend on a local setting. */
	memset(&out, 0, sizeof(out));
	assert(packet_decode(&f, enc0, l0, &out) == 0);
	assert(out.compressed == 0);
	assert(memcmp(out.payload, src, sizeof(src)) == 0);

	/* Damaged compressed payload must be rejected, not passed to the VPN. */
	size_t hlen = enc1[7];				 /* magic(4)+ver+type+flags+hdrlen */
	memset(enc1 + hlen, 0xff, l1 - hlen);
	assert(packet_decode(&f, enc1, l1, &out) != 0);
}

static void test_tcp_framing(void)
{
	int sv[2];
	assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
	for (int i = 0; i < 2; i++)
		fcntl(sv[i], F_SETFL, fcntl(sv[i], F_GETFL, 0) | O_NONBLOCK);

	tcp_stream_t tx, rx;
	tr_tcp_init(&tx, sv[0]);
	tr_tcp_init(&rx, sv[1]);

	uint8_t a[10], b[1000], c[5], out[2000];
	size_t len = 0;
	for (size_t i = 0; i < sizeof(a); i++) a[i] = (uint8_t)i;
	for (size_t i = 0; i < sizeof(b); i++) b[i] = (uint8_t)(i * 7);
	memset(c, 0xab, sizeof(c));

	/* Send all three frames in one go; the receiver must split them correctly. */
	assert(tr_tcp_send(&tx, a, sizeof(a)) == 0);
	assert(tr_tcp_send(&tx, b, sizeof(b)) == 0);
	assert(tr_tcp_send(&tx, c, sizeof(c)) == 0);

	assert(tr_tcp_recv(&rx, out, sizeof(out), &len) == 1);
	assert(len == sizeof(a) && memcmp(out, a, len) == 0);
	assert(tr_tcp_recv(&rx, out, sizeof(out), &len) == 1);
	assert(len == sizeof(b) && memcmp(out, b, len) == 0);
	assert(tr_tcp_recv(&rx, out, sizeof(out), &len) == 1);
	assert(len == sizeof(c) && memcmp(out, c, len) == 0);
	assert(tr_tcp_recv(&rx, out, sizeof(out), &len) == 0);

	close(sv[0]);
	close(sv[1]);

	assert(tr_parse("tcp") == TR_TCP);
	assert(tr_parse("udp") == TR_UDP);
}

int main(void)
{
	static const uint8_t v4pkt[] = {
		0x45,0x00,0x00,0x14,0x00,0x00,0x00,0x00,0x40,0x11,0x00,0x00,
		0x0a,0x08,0x00,0x01,0x0a,0x08,0x00,0x02
	};
	static const uint8_t v6pkt[] = {
		0x60,0x00,0x00,0x00,0x00,0x08,0x11,0x40,
		0xfd,0x00,0x52,0x56,0x50,0x4e,0,0,0,0,0,0,0,0,0,1,
		0xfd,0x00,0x52,0x56,0x50,0x4e,0,0,0,0,0,0,0,0,0,2
	};

	g_log_level = LOG_ERROR;

	packet_format_t f;
	format_default(&f);
	roundtrip(&f, v4pkt, sizeof(v4pkt));
	roundtrip(&f, v6pkt, sizeof(v6pkt));

	/* no optional fields at all */
	f.use_session = f.use_seq = f.use_ts = f.use_payload_len = 0;
	roundtrip(&f, v4pkt, sizeof(v4pkt));

	/* everything on, little endian, custom magic */
	format_default(&f);
	f.use_ts = 1;
	f.little_endian = 1;
	memcpy(f.magic, "RVN2", 4);
	f.magic_len = 4;
	f.version = 2;
	roundtrip(&f, v6pkt, sizeof(v6pkt));

	/* empty payload (keepalive) */
	roundtrip(&f, NULL, 0);

	/* format mismatch rejected: sender has a field the receiver cannot parse */
	{
		packet_format_t a, b;
		format_default(&a);
		a.use_ts = 1;
		b = a;
		b.use_ts = 0;
		uint8_t buf[256];
		vpn_packet_t p;
		memset(&p, 0, sizeof(p));
		p.type = PKT_DATA;
		size_t len = 0;
		assert(packet_encode(&a, &p, buf, sizeof(buf), &len) == 0);
		assert(packet_decode(&b, buf, len, &p) != 0);
	}
	/* magic mismatch rejected */
	{
		packet_format_t a, b;
		format_default(&a);
		b = a;
		b.magic[0] = 'X';
		uint8_t buf[256];
		vpn_packet_t p;
		memset(&p, 0, sizeof(p));
		p.type = PKT_DATA;
		size_t len = 0;
		assert(packet_encode(&a, &p, buf, sizeof(buf), &len) == 0);
		assert(packet_decode(&b, buf, len, &p) != 0);
	}

	/* truncated packet rejected */
	{
		packet_format_t d;
		format_default(&d);
		uint8_t buf[256];
		vpn_packet_t p;
		memset(&p, 0, sizeof(p));
		p.type = PKT_DATA;
		p.payload = (uint8_t *)v4pkt;
		p.payload_len = sizeof(v4pkt);
		size_t len = 0;
		assert(packet_encode(&d, &p, buf, sizeof(buf), &len) == 0);
		assert(packet_decode(&d, buf, len - 1, &p) != 0);
	}

	/* config parser */
	{
		vpn_config_t c;
		config_defaults(&c, 0);
		assert(config_load("config/client.conf.example", &c, 0) == 0);
		assert(c.port > 0 && c.port < 65536);
		assert(!strcmp(c.transport, "udp") || !strcmp(c.transport, "tcp"));
		assert(c.compress == 0 || c.compress == 1);
		assert(c.mtu == 1400);
		assert(c.prefix4 == 24);
		assert(c.format.use_session == 1);
		assert(c.format.magic_len == 4);
		assert(c.password[0] != '\0');
	}

	/* SHA-256 known vectors (FIPS 180-4) */
	expect_sha("", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
	expect_sha("abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
	expect_sha("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
			   "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");

	/* auth hash / constant-time compare */
	{
		uint8_t chal[RVPN_CHALLENGE_LEN], good[32], bad[32], other[32];
		for (size_t i = 0; i < sizeof(chal); i++) chal[i] = (uint8_t)i;
		auth_hash("secret", chal, sizeof(chal), good);
		auth_hash("secret", chal, sizeof(chal), other);
		assert(digest_eq(good, other));
		auth_hash("wrong", chal, sizeof(chal), bad);
		assert(!digest_eq(good, bad));
		auth_hash("secret", chal, sizeof(chal) - 1, bad);
		assert(!digest_eq(good, bad));
	}

	/* auth packet types roundtrip */
	{
		packet_format_t a;
		format_default(&a);
		uint8_t buf[256];
		vpn_packet_t p, out;
		auth_payload_t ap;
		memset(&ap, 0x5a, sizeof(ap));
		memset(&p, 0, sizeof(p));
		p.type = PKT_AUTH;
		p.payload = (uint8_t *)&ap;
		p.payload_len = sizeof(ap);
		size_t len = 0;
		assert(packet_encode(&a, &p, buf, sizeof(buf), &len) == 0);
		memset(&out, 0, sizeof(out));
		assert(packet_decode(&a, buf, len, &out) == 0);
		assert(out.type == PKT_AUTH);
		assert(out.payload_len == sizeof(ap));
		assert(memcmp(out.payload, &ap, sizeof(ap)) == 0);
	}

	/* IP destination extraction */
	{
		uint8_t out[16]; size_t n = 0;
		assert(ip_dest(v4pkt, sizeof(v4pkt), out, &n) == 4);
		assert(memcmp(out, v4pkt + 16, 4) == 0);
		assert(ip_dest(v6pkt, sizeof(v6pkt), out, &n) == 16);
		assert(memcmp(out, v6pkt + 24, 16) == 0);
	}

	test_compression();
	test_tcp_framing();

	printf("all tests passed\n");
	return 0;
}
