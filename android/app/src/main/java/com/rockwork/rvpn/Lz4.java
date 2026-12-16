package com.rockwork.rvpn;

import java.io.ByteArrayOutputStream;
import java.util.Arrays;

/**
 * Minimal LZ4 block codec (same wire format as liblz4's LZ4_compress_default /
 * LZ4_decompress_safe used by packet.c).
 */
public final class Lz4 {
	private static final int MIN_MATCH = 4;
	private static final int MAX_DISTANCE = 65535;
	private static final int HASH_LOG = 12;
	private static final int HASH_SIZE = 1 << HASH_LOG;

	private Lz4() {}

	public static byte[] compress(byte[] src) {
		return compress(src, src.length);
	}

	/** Greedy hash-table matcher; emits a valid LZ4 block even when nothing is compressible. */
	public static byte[] compress(byte[] src, int length) {
		ByteArrayOutputStream out = new ByteArrayOutputStream(length + length / 255 + 32);
		int[] table = new int[HASH_SIZE];
		Arrays.fill(table, -1);
		int anchor = 0;
		int i = 0;
		// LZ4 blocks must end with at least 5 literal bytes; liblz4 relies on this
		// in its fast decode path. Leave the tail for the final literal-only sequence.
		int lastStart = length - 5 - MIN_MATCH;
		while (i <= lastStart) {
			int seq = read32(src, i);
			int h = hash(seq);
			int ref = table[h];
			table[h] = i;
			int matchLen = 0;
			if (ref >= 0 && i - ref <= MAX_DISTANCE && read32(src, ref) == seq) {
				matchLen = MIN_MATCH;
				int max = length - 5 - i;
				while (matchLen < max && src[ref + matchLen] == src[i + matchLen]) matchLen++;
			}
			if (matchLen >= MIN_MATCH) {
				emitSequence(out, src, anchor, i, i - ref, matchLen - MIN_MATCH);
				int end = i + matchLen;
				for (int p = i + 1; p <= lastStart && p < end; p++) {
					table[hash(read32(src, p))] = p;
				}
				i = end;
				anchor = end;
			} else {
				i++;
			}
		}
		emitLastLiterals(out, src, anchor, length);
		return out.toByteArray();
	}

	public static byte[] decompress(byte[] src, int length, int maxOut) {
		byte[] out = new byte[maxOut];
		int i = 0, o = 0;
		while (i < length) {
			int token = src[i++] & 0xff;
			int lit = token >>> 4;
			if (lit == 15) {
				int b;
				do {
					if (i >= length) throw new IllegalArgumentException("truncated literal length");
					b = src[i++] & 0xff;
					lit += b;
				} while (b == 255);
			}
			if (lit > length - i || lit > maxOut - o) {
				throw new IllegalArgumentException("bad literal length");
			}
			System.arraycopy(src, i, out, o, lit);
			i += lit;
			o += lit;
			if (i >= length) break; // last literals, no match follows

			if (i + 2 > length) throw new IllegalArgumentException("truncated offset");
			int offset = (src[i++] & 0xff) | ((src[i++] & 0xff) << 8);
			if (offset < 1 || offset > o || offset > MAX_DISTANCE) {
				throw new IllegalArgumentException("bad match offset");
			}
			int ml = token & 0x0f;
			if (ml == 15) {
				int b;
				do {
					if (i >= length) throw new IllegalArgumentException("truncated match length");
					b = src[i++] & 0xff;
					ml += b;
				} while (b == 255);
			}
			ml += MIN_MATCH;
			if (ml > maxOut - o) throw new IllegalArgumentException("bad match length");
			for (int k = 0; k < ml; k++) {
				out[o] = out[o - offset];
				o++;
			}
		}
		return Arrays.copyOf(out, o);
	}

	private static void emitSequence(ByteArrayOutputStream out, byte[] src,
			int litStart, int litEnd, int offset, int ml) {
		int lit = litEnd - litStart;
		out.write((Math.min(lit, 15) << 4) | Math.min(ml, 15));
		writeLength(out, lit - 15);
		out.write(src, litStart, lit);
		out.write(offset & 0xff);
		out.write((offset >>> 8) & 0xff);
		writeLength(out, ml - 15);
	}

	private static void emitLastLiterals(ByteArrayOutputStream out, byte[] src, int start, int end) {
		int lit = end - start;
		if (lit == 0) return;
		out.write(Math.min(lit, 15) << 4);
		writeLength(out, lit - 15);
		out.write(src, start, lit);
	}

	/** Extended length bytes: 255 chunks followed by the remainder (only when >= 15). */
	private static void writeLength(ByteArrayOutputStream out, int extra) {
		if (extra < 0) return;
		while (extra >= 255) {
			out.write(255);
			extra -= 255;
		}
		out.write(extra);
	}

	private static int read32(byte[] b, int i) {
		return (b[i] & 0xff) | ((b[i + 1] & 0xff) << 8) |
				((b[i + 2] & 0xff) << 16) | ((b[i + 3] & 0xff) << 24);
	}

	private static int hash(int seq) {
		return (int) (((seq & 0xffffffffL) * 2654435761L) >>> (32 - HASH_LOG)) & (HASH_SIZE - 1);
	}
}
