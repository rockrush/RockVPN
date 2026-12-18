/* configurable wire format for RVPN packets.
 *
 * The header is self-describing: a magic, version, type, flags and a header-length byte are always present,
 * followed by optional fields whose presence is encoded in `flags`.  Both peers must use a compatible
 * `packet_format_t` (loaded from their config files).
 *
 * Wire layout (all integers in network byte order unless configured otherwise):
 *
 *   +--------...--------+
 *   | magic (N bytes)   |   N = format.magic_len
 *   +-------------------+
 *   | version	(1)	|
 *   | type	   (1)	|
 *   | flags	  (1)	|
 *   | hdr_len	(1)	|   total header length in bytes
 *   | [session   (4)]   |   if FLAG_SESSION
 *   | [sequence  (4)]   |   if FLAG_SEQ
 *   | [timestamp (8)]   |   if FLAG_TS
 *   | [payloadlen(2)]   |   if FLAG_PAYLOAD_LEN
 *   +-------------------+
 *   | payload (variable)|
 *   +-------------------+
 *
 * To add a new field: add a FLAG_ bit, extend the format struct and config parser, and add encode/decode cases in packet.c.
 * Everything downstream works on the versioned hdr_len so old peers reject unknown layouts.
 */
#ifndef RVPN_PACKET_H
#define RVPN_PACKET_H

#include <stddef.h>
#include <stdint.h>

#define RVPN_MAGIC_MAX 8
#define RVPN_DEFAULT_MAGIC "RVPN"
#define RVPN_VERSION 1

/* flags byte */
#define FLAG_SESSION	0x01u
#define FLAG_SEQ	0x02u
#define FLAG_TS		0x04u
#define FLAG_PAYLOAD_LEN	0x08u
#define FLAG_IPV6	0x10u   /* payload carries an IPv6 packet */
#define FLAG_COMPRESSED	0x20u   /* payload is LZ4 compressed */
#define FLAG_KNOWN	(FLAG_SESSION|FLAG_SEQ|FLAG_TS|FLAG_PAYLOAD_LEN|FLAG_IPV6|FLAG_COMPRESSED)
/* These describe the individual packet, not the configured header layout. */
#define FLAG_PER_PACKET	(FLAG_IPV6|FLAG_COMPRESSED)

/* packet types */
typedef enum {
	PKT_DATA	= 0,
	PKT_HELLO	= 1,	/* client -> server: start handshake */
	PKT_HELLO_ACK	= 2,	/* server -> client: challenge */
	PKT_KEEPALIVE	= 3,
	PKT_ERROR	= 4,
	PKT_AUTH	= 5,	/* client -> server: SHA256(password || challenge) */
	PKT_AUTH_OK	= 6,	/* server -> client: authenticated + assigned addresses */
	PKT_AUTH_FAIL	= 7,	/* server -> client: wrong password / re-auth required */
	PKT_KA_ACK	  = 8	/* server -> client: keepalive reply (liveness check) */
} pkt_type_t;

typedef struct {
	uint8_t magic[RVPN_MAGIC_MAX];
	size_t  magic_len;
	uint8_t version;
	int	 use_session;
	int	 use_seq;
	int	 use_ts;
	int	 use_payload_len;
	int	 little_endian;	/* 0 = network/big-endian (default) */
} packet_format_t;

typedef struct {
	uint8_t  type;
	uint32_t session_id;
	uint32_t seq;
	uint64_t ts;
	int	  is_ipv6;
	int	  compressed;	   /* encode: try LZ4; decode: set if peer compressed */
	uint8_t *payload;	   /* points into caller buffer (or scratch) on decode */
	size_t   payload_len;
} vpn_packet_t;

/* PKT_HELLO: requested addresses (C->S). Also reused by PKT_AUTH_OK (S->C)
 * to deliver the assigned addresses. Multi-byte fields in network order. */
typedef struct {
	uint32_t ipv4;		  /* requested/assigned IPv4, 0 = none */
	uint8_t  ipv6[16];	  /* requested/assigned IPv6, all-zero = none */
	uint16_t mtu;
	uint16_t reserved;
} __attribute__((packed)) hello_payload_t;

/* PKT_AUTH_OK appends this block after hello_payload_t so the client does not
 * need to configure any local address, netmask or gateway: everything comes
 * from the server. Multi-byte fields are in network byte order. */
typedef struct {
	uint32_t gateway4;		/* 0 = split tunnel (no IPv4 default route) */
	uint32_t netmask4;
	uint8_t  gateway6[16];	/* all-zero = no IPv6 default route */
	uint8_t  prefix6;
	uint8_t  reserved[3];
} __attribute__((packed)) route_payload_t;

/* PKT_HELLO_ACK: server challenge (S->C) */
typedef struct {
	uint8_t  challenge[16];
	uint16_t mtu;		   /* server MTU, network order */
	uint16_t reserved;
} __attribute__((packed)) challenge_payload_t;

/* PKT_AUTH: password proof (C->S), always 32 bytes */
typedef struct {
	uint8_t hash[32];	   /* SHA256(password_bytes || challenge) */
} auth_payload_t;

/* Length of the random challenge sent by the server. */
#define RVPN_CHALLENGE_LEN 16

void format_default(packet_format_t *f);

/* Compute header length implied by a format and a flags byte. */
size_t format_hdr_len(const packet_format_t *f, uint8_t flags);
/* Flags byte implied by a format (without IP version bit). */
uint8_t format_flags(const packet_format_t *f);

/* Encode/decode. Encode returns bytes written or -1. Decode returns 0/-1 and
 * fills p; p->payload aliases buf. use_seq/use_ts fields are zero when absent. */
int packet_encode(const packet_format_t *f, const vpn_packet_t *p, uint8_t *buf, size_t cap, size_t *outlen);
int packet_decode(const packet_format_t *f, const uint8_t *buf, size_t len, vpn_packet_t *p);

/* Integer helpers honouring format->little_endian. */
uint16_t f_put16(const packet_format_t *f, uint16_t v);
uint32_t f_put32(const packet_format_t *f, uint32_t v);
uint64_t f_put64(const packet_format_t *f, uint64_t v);
uint16_t f_get16(const packet_format_t *f, const uint8_t *p);
uint32_t f_get32(const packet_format_t *f, const uint8_t *p);
uint64_t f_get64(const packet_format_t *f, const uint8_t *p);

#endif
