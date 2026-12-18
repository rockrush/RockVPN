package com.rockwork.rvpn;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;

/** Java port of common/packet.c: configurable RVPN header encode/decode. */
public final class PacketCodec {
	// Packet types (common/packet.h)
	public static final int PKT_DATA = 0;
	public static final int PKT_HELLO = 1;
	public static final int PKT_HELLO_ACK = 2;
	public static final int PKT_KEEPALIVE = 3;
	public static final int PKT_ERROR = 4;
	public static final int PKT_AUTH = 5;
	public static final int PKT_AUTH_OK = 6;
	public static final int PKT_AUTH_FAIL = 7;
	public static final int PKT_KA_ACK = 8;

	private static final int FLAG_SESSION = 0x01;
	private static final int FLAG_SEQ = 0x02;
	private static final int FLAG_TS = 0x04;
	private static final int FLAG_PAYLOAD_LEN = 0x08;
	private static final int FLAG_IPV6 = 0x10;
	private static final int FLAG_COMPRESSED = 0x20;
	private static final int FLAG_KNOWN = FLAG_SESSION | FLAG_SEQ | FLAG_TS |
			FLAG_PAYLOAD_LEN | FLAG_IPV6 | FLAG_COMPRESSED;
	private static final int FLAG_PER_PACKET = FLAG_IPV6 | FLAG_COMPRESSED;
	public static final int RVPN_CHALLENGE_LEN = 16;

	private PacketCodec() {}

	/** Decoded packet; payload is a fresh byte array. */
	public static final class Decoded {
		public int type;
		public int sessionId;
		public int seq;
		public long ts;
		public boolean ipv6;
		public boolean compressed;
		public byte[] payload;
	}

	private static int formatFlags(RvpnConfig c) {
		int f = 0;
		if (c.useSession) f |= FLAG_SESSION;
		if (c.useSeq) f |= FLAG_SEQ;
		if (c.useTs) f |= FLAG_TS;
		if (c.usePayloadLen) f |= FLAG_PAYLOAD_LEN;
		return f;
	}

	private static int hdrLen(RvpnConfig c, int flags) {
		int n = c.magicBytes().length + 4; // version, type, flags, hdr_len
		if ((flags & FLAG_SESSION) != 0) n += 4;
		if ((flags & FLAG_SEQ) != 0) n += 4;
		if ((flags & FLAG_TS) != 0) n += 8;
		if ((flags & FLAG_PAYLOAD_LEN) != 0) n += 2;
		return n;
	}

	public static byte[] encode(RvpnConfig c, int type, int sessionId, int seq, long ts, boolean ipv6, byte[] payload) {
		if (payload == null) payload = new byte[0];
		int flags = formatFlags(c);
		if (ipv6) flags |= FLAG_IPV6;

		byte[] body = payload;
		if (c.compress && body.length > 0) {
			byte[] packed = Lz4.compress(body);
			if (packed.length < body.length) { // only when it actually pays off (packet.c)
				flags |= FLAG_COMPRESSED;
				body = packed;
			}
		}

		int hl = hdrLen(c, flags);
		if (hl > 255 || body.length > 65535) return null;
		ByteBuffer b = ByteBuffer.allocate(hl + body.length).order(c.littleEndian ? ByteOrder.LITTLE_ENDIAN : ByteOrder.BIG_ENDIAN);
		b.put(c.magicBytes());
		b.put((byte) c.version);
		b.put((byte) type);
		b.put((byte) flags);
		b.put((byte) hl);
		if ((flags & FLAG_SESSION) != 0) b.putInt(sessionId);
		if ((flags & FLAG_SEQ) != 0) b.putInt(seq);
		if ((flags & FLAG_TS) != 0) b.putLong(ts);
		if ((flags & FLAG_PAYLOAD_LEN) != 0) b.putShort((short) body.length);
		b.put(body);
		return b.array();
	}

	public static Decoded decode(RvpnConfig c, byte[] buf) {
		if (buf == null) return null;
		byte[] magic = c.magicBytes();
		if (buf.length < magic.length + 4) return null;
		for (int i = 0; i < magic.length; i++) {
			if (buf[i] != magic[i]) return null;
		}
		ByteOrder order = c.littleEndian ? ByteOrder.LITTLE_ENDIAN : ByteOrder.BIG_ENDIAN;
		ByteBuffer b = ByteBuffer.wrap(buf).order(order);
		b.position(magic.length);
		int version = b.get() & 0xff;
		if (version != (c.version & 0xff)) return null;
		Decoded p = new Decoded();
		p.type = b.get() & 0xff;
		int flags = b.get() & 0xff;
		if ((flags & ~FLAG_KNOWN) != 0) return null;
		if ((flags & ~FLAG_PER_PACKET) != formatFlags(c)) return null;
		int hl = b.get() & 0xff;
		int expect = hdrLen(c, flags);
		if (hl != expect || buf.length < expect) return null;

		if ((flags & FLAG_SESSION) != 0) p.sessionId = b.getInt();
		if ((flags & FLAG_SEQ) != 0) p.seq = b.getInt();
		if ((flags & FLAG_TS) != 0) p.ts = b.getLong();

		int declared;
		if ((flags & FLAG_PAYLOAD_LEN) != 0) {
			declared = b.getShort() & 0xffff;
			if (b.position() + declared > buf.length) return null;
		} else {
			declared = buf.length - expect;
		}
		p.ipv6 = (flags & FLAG_IPV6) != 0;
		p.compressed = (flags & FLAG_COMPRESSED) != 0;
		int payStart = b.position();
		try {
			if (p.compressed) {
				byte[] packed = Arrays.copyOfRange(buf, payStart, payStart + declared);
				p.payload = Lz4.decompress(packed, declared, 65536);
			} else {
				p.payload = Arrays.copyOfRange(buf, payStart, payStart + declared);
			}
		} catch (RuntimeException e) {
			return null;
		}
		return p;
	}

	/* ---- control payload builders/parsers (host-independent network order) ---- */

	public static byte[] helloPayload(String addr4, String addr6, int mtu) {
		ByteBuffer b = ByteBuffer.allocate(24).order(ByteOrder.BIG_ENDIAN);
		b.putInt(parseIpv4(addr4));
		byte[] a6 = parseIpv6(addr6);
		b.put(a6 != null ? a6 : new byte[16]);
		b.putShort((short) mtu);
		b.putShort((short) 0); // reserved
		return b.array();
	}

	/** AUTH_OK: hello_payload_t followed by route_payload_t (all network order). */
	public static final class HelloAck {
		public int ipv4;
		public byte[] ipv6 = new byte[16];
		public int mtu;
		public int gateway4;        /* 0 = IPv4 split tunnel */
		public int netmask4;
		public byte[] gateway6 = new byte[16]; /* all-zero = IPv6 split tunnel */
		public int prefix6;
	}

	public static HelloAck parseHelloAck(byte[] p) {
		if (p == null || p.length < 24 + 28) return null;
		ByteBuffer b = ByteBuffer.wrap(p).order(ByteOrder.BIG_ENDIAN);
		HelloAck a = new HelloAck();
		a.ipv4 = b.getInt();
		b.get(a.ipv6);
		a.mtu = b.getShort() & 0xffff;
		b.getShort(); // reserved
		a.gateway4 = b.getInt();
		a.netmask4 = b.getInt();
		b.get(a.gateway6);
		a.prefix6 = b.get() & 0xff;
		return a;
	}

	public static byte[] authPayload(byte[] proof) {
		return Arrays.copyOf(proof, 32);
	}

	public static int parseIpv4(String s) {
		if (s == null || s.trim().isEmpty()) return 0;
		try {
			byte[] a = java.net.InetAddress.getByName(s).getAddress();
			if (a.length != 4) return 0;
			return ByteBuffer.wrap(a).getInt(); // network order as uint32
		} catch (Exception e) {
			return 0;
		}
	}

	public static byte[] parseIpv6(String s) {
		if (s == null || s.trim().isEmpty()) return null;
		try {
			byte[] a = java.net.InetAddress.getByName(s).getAddress();
			return a.length == 16 ? a : null;
		} catch (Exception e) {
			return null;
		}
	}
}
