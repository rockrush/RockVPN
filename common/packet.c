/* packet.c - configurable wire format implementation */
#include "packet.h"
#include "util.h"

#include <arpa/inet.h>
#include <lz4.h>
#include <string.h>

#define RVPN_MAX_PAYLOAD 65535
/* Single-threaded program: scratch buffers are safe to reuse. */
static uint8_t g_comp_buf[LZ4_COMPRESSBOUND(RVPN_MAX_PAYLOAD)];
static uint8_t g_decomp_buf[RVPN_MAX_PAYLOAD + 1];

void format_default(packet_format_t *f)
{
	memset(f, 0, sizeof(*f));
	memcpy(f->magic, RVPN_DEFAULT_MAGIC, sizeof(RVPN_DEFAULT_MAGIC) - 1);
	f->magic_len = sizeof(RVPN_DEFAULT_MAGIC) - 1;
	f->version = RVPN_VERSION;
	f->use_session = 1;
	f->use_seq = 1;
	f->use_ts = 0;
	f->use_payload_len = 1;
	f->little_endian = 0;
}

uint8_t format_flags(const packet_format_t *f)
{
	uint8_t fl = 0;
	if (f->use_session)	 fl |= FLAG_SESSION;
	if (f->use_seq)		 fl |= FLAG_SEQ;
	if (f->use_ts)		  fl |= FLAG_TS;
	if (f->use_payload_len) fl |= FLAG_PAYLOAD_LEN;
	return fl;
}

size_t format_hdr_len(const packet_format_t *f, uint8_t flags)
{
	size_t n = f->magic_len + 4; /* version, type, flags, hdr_len */
	if (flags & FLAG_SESSION)	 n += 4;
	if (flags & FLAG_SEQ)		 n += 4;
	if (flags & FLAG_TS)		  n += 8;
	if (flags & FLAG_PAYLOAD_LEN) n += 2;
	return n;
}

/* ---- endian helpers ---- */
static uint32_t swap32(uint32_t v)
{
	return ((v & 0x000000ffu) << 24) | ((v & 0x0000ff00u) << 8) |
		   ((v & 0x00ff0000u) >> 8)  | ((v & 0xff000000u) >> 24);
}
static uint64_t swap64(uint64_t v)
{
	return ((uint64_t)swap32((uint32_t)v) << 32) | swap32((uint32_t)(v >> 32));
}

uint16_t f_put16(const packet_format_t *f, uint16_t v)
{
	if (!f->little_endian) v = htons(v);
	return v;
}
uint32_t f_put32(const packet_format_t *f, uint32_t v)
{
	if (!f->little_endian) v = htonl(v);
	return v;
}
uint64_t f_put64(const packet_format_t *f, uint64_t v)
{
	if (!f->little_endian) v = swap64(v);
	return v;
}
uint16_t f_get16(const packet_format_t *f, const uint8_t *p)
{
	uint16_t v;
	memcpy(&v, p, 2);
	return f->little_endian ? v : ntohs(v);
}
uint32_t f_get32(const packet_format_t *f, const uint8_t *p)
{
	uint32_t v;
	memcpy(&v, p, 4);
	return f->little_endian ? v : ntohl(v);
}
uint64_t f_get64(const packet_format_t *f, const uint8_t *p)
{
	uint64_t v;
	memcpy(&v, p, 8);
	return f->little_endian ? v : swap64(v);
}

/* ---- encode / decode ---- */
int packet_encode(const packet_format_t *f, const vpn_packet_t *p,
				  uint8_t *buf, size_t cap, size_t *outlen)
{
	uint8_t flags = format_flags(f);
	if (p->is_ipv6) flags |= FLAG_IPV6;

	const uint8_t *payload = p->payload;
	size_t plen = p->payload_len;
	/* Compress only when it actually pays off; FLAG_COMPRESSED is per-packet,
	 * so a peer with compression disabled can still decode our packets. */
	if (p->compressed && plen > 0 && p->payload) {
		int clen = LZ4_compress_default((const char *)p->payload,
										(char *)g_comp_buf,
										(int)plen, (int)sizeof(g_comp_buf));
		if (clen > 0 && (size_t)clen < plen) {
			log_msg(LOG_DEBUG, "LZ4 compressed %zu -> %d bytes", p->payload_len, clen);
			flags |= FLAG_COMPRESSED;
			payload = g_comp_buf;
			plen = (size_t)clen;
		}
	}

	size_t hl = format_hdr_len(f, flags);
	size_t total = hl + plen;
	if (!buf || !outlen || cap < total || hl > 255 || plen > RVPN_MAX_PAYLOAD)
		return -1;

	size_t o = 0;
	memcpy(buf + o, f->magic, f->magic_len); o += f->magic_len;
	buf[o++] = f->version;
	buf[o++] = (uint8_t)p->type;
	buf[o++] = flags;
	buf[o++] = (uint8_t)hl;

	if (flags & FLAG_SESSION) {
		uint32_t v = f_put32(f, p->session_id);
		memcpy(buf + o, &v, 4); o += 4;
	}
	if (flags & FLAG_SEQ) {
		uint32_t v = f_put32(f, p->seq);
		memcpy(buf + o, &v, 4); o += 4;
	}
	if (flags & FLAG_TS) {
		uint64_t v = f_put64(f, p->ts);
		memcpy(buf + o, &v, 8); o += 8;
	}
	if (flags & FLAG_PAYLOAD_LEN) {
		uint16_t v = f_put16(f, (uint16_t)plen);
		memcpy(buf + o, &v, 2); o += 2;
	}
	if (plen && payload)
		memcpy(buf + o, payload, plen);

	*outlen = total;
	return 0;
}

int packet_decode(const packet_format_t *f, const uint8_t *buf, size_t len,
				  vpn_packet_t *p)
{
	if (!f || !buf || !p || len < f->magic_len + 4)
		return -1;
	if (memcmp(buf, f->magic, f->magic_len) != 0) {
		log_msg(LOG_DEBUG, "magic mismatch");
		return -1;
	}
	size_t o = f->magic_len;
	uint8_t version = buf[o++];
	if (version != f->version) {
		log_msg(LOG_DEBUG, "version mismatch %u != %u", version, f->version);
		return -1;
	}
	p->type = buf[o++];
	uint8_t flags = buf[o++];
	if (flags & ~FLAG_KNOWN) {
		log_msg(LOG_DEBUG, "unknown flags %02x", flags);
		return -1;
	}
	/* Require both peers to use the same optional-field layout. Without this,
	 * a byte-order or field-layout mismatch would silently corrupt payloads. */
	if ((flags & ~FLAG_PER_PACKET) != format_flags(f)) {
		log_msg(LOG_DEBUG, "format flags mismatch %02x != %02x",
				flags & ~FLAG_PER_PACKET, format_flags(f));
		return -1;
	}
	uint8_t hdr_len = buf[o++];
	size_t expect = format_hdr_len(f, flags);
	if (hdr_len != expect || len < expect) {
		log_msg(LOG_DEBUG, "bad header length %u (expect %zu, len %zu)",
				hdr_len, expect, len);
		return -1;
	}

	p->session_id = 0; p->seq = 0; p->ts = 0;
	if (flags & FLAG_SESSION) { p->session_id = f_get32(f, buf + o); o += 4; }
	if (flags & FLAG_SEQ)	 { p->seq = f_get32(f, buf + o); o += 4; }
	if (flags & FLAG_TS)	  { p->ts = f_get64(f, buf + o); o += 8; }

	size_t declared = len - expect;
	if (flags & FLAG_PAYLOAD_LEN) {
		declared = f_get16(f, buf + o); o += 2;
		if (o + declared > len) {
			log_msg(LOG_DEBUG, "payload length %zu exceeds packet", declared);
			return -1;
		}
	}
	p->is_ipv6 = (flags & FLAG_IPV6) ? 1 : 0;
	p->compressed = (flags & FLAG_COMPRESSED) ? 1 : 0;
	if (p->compressed) {
		int dlen = LZ4_decompress_safe((const char *)buf + o,
									   (char *)g_decomp_buf,
									   (int)declared, (int)sizeof(g_decomp_buf));
		if (dlen < 0) {
			log_msg(LOG_DEBUG, "LZ4 decompression failed (%zu bytes)", declared);
			return -1;
		}
		p->payload = g_decomp_buf;
		p->payload_len = (size_t)dlen;
	} else {
		p->payload = (uint8_t *)buf + o;
		p->payload_len = declared;
	}
	return 0;
}
