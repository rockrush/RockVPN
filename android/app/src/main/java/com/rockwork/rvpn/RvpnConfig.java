package com.rockwork.rvpn;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/* Client configuration. */
public final class RvpnConfig {
	public String transport = "tcp";
	public int port = 80;			// 修改：服务器端口
	public String server = "127.0.0.1";	// 修改：服务器地址
	public String gateway4 = "10.8.0.1";
	public String gateway6 = "fd00:5256:504e::1";

	public String addr4 = "10.8.0.5";
	public String netmask4 = "255.255.255.0";
	public int prefix4 = 24;
	public String addr6 = "fd00:5256:504e::5";
	public int prefix6 = 64;

	public int mtu = 1400;
	public int keepalive = 10;
	public int logLevel = 2;
	public boolean compress = false;
	public String password = "change-me-please";	// 登录密码

	// [format]
	public String magic = "RVPN";
	public int version = 1;
	public boolean useSession = true;
	public boolean useSeq = true;
	public boolean useTs = false;
	public boolean usePayloadLen = true;
	public boolean littleEndian = true;

	public static RvpnConfig exampleDefaults() {
		return new RvpnConfig();
	}

	public boolean isTcp() {
		return "tcp".equalsIgnoreCase(transport == null ? "" : transport.trim());
	}

	/* Empty gateway means split tunnelling for that address family. */
	public boolean full4() {
		return gateway4 != null && !gateway4.trim().isEmpty();
	}

	public boolean full6() {
		return gateway6 != null && !gateway6.trim().isEmpty();
	}

	public boolean isFullTunnel() {
		return full4() || full6();
	}

	public int effectiveLogLevel() {
		return Math.max(0, Math.min(3, logLevel));
	}

	/** Keep netmask text and the derived prefix length in sync (like config_load()). */
	public void applyNetmask(String mask) {
		netmask4 = mask;
		prefix4 = prefixFromNetmask(mask);
	}

	private static boolean bool(String v, boolean dflt) {
		if (v == null) return dflt;
		String s = v.trim().toLowerCase();
		if (s.equals("yes") || s.equals("true") || s.equals("on") || s.equals("1")) return true;
		if (s.equals("no") || s.equals("false") || s.equals("off") || s.equals("0")) return false;
		return dflt;
	}

	private static int prefixFromNetmask(String mask) {
		try {
			byte[] b = InetAddress.getByName(mask.trim()).getAddress();
			if (b.length != 4) return 24;
			int p = 0;
			for (byte x : b) {
				int v = x & 0xff;
				for (int bit = 7; bit >= 0; bit--) {
					if ((v & (1 << bit)) != 0) p++;
					else return p;
				}
			}
			return p;
		} catch (UnknownHostException e) {
			return 24;
		}
	}

	/* Parse the same key=value syntax (including [format] and inline comments) */
	public static RvpnConfig parse(String text) {
		RvpnConfig c = new RvpnConfig();
		if (text == null) return c;
		String section = "";
		for (String raw : text.split("\\r?\\n")) {
			String line = raw.trim();
			if (line.isEmpty() || line.startsWith("#") || line.startsWith(";")) continue;
			if (line.startsWith("[")) {
				int end = line.indexOf(']');
				section = end > 0 ? line.substring(1, end).trim().toLowerCase() : "";
				continue;
			}
			int eq = line.indexOf('=');
			if (eq < 0) continue;
			String key = line.substring(0, eq).trim().toLowerCase();
			String val = line.substring(eq + 1).trim();
			// Strip inline comments preceded by whitespace ("key = value # comment").
			for (int i = 0; i < val.length(); i++) {
				char ch = val.charAt(i);
				if ((ch == '#' || ch == ';') && i > 0 && Character.isWhitespace(val.charAt(i - 1))) {
					val = val.substring(0, i).trim();
					break;
				}
			}
			if (key.isEmpty() || val.isEmpty()) continue;

			if ("format".equals(section)) {
				switch (key) {
					case "magic": c.magic = val; break;
					case "version": c.version = parseInt(val, c.version); break;
					case "use_session": c.useSession = bool(val, c.useSession); break;
					case "use_seq": c.useSeq = bool(val, c.useSeq); break;
					case "use_ts": c.useTs = bool(val, c.useTs); break;
					case "use_payload_len": c.usePayloadLen = bool(val, c.usePayloadLen); break;
					case "little_endian": c.littleEndian = bool(val, c.littleEndian); break;
					default: break;
				}
				continue;
			}

			switch (key) {
				case "dev": break; // ignored on Android
				case "transport": c.transport = val.toLowerCase(); break;
				case "server": c.server = val; break;
				case "port": c.port = parseInt(val, c.port); break;
				case "mtu": c.mtu = parseInt(val, c.mtu); break;
				case "log_level": c.logLevel = parseInt(val, c.logLevel); break;
				case "addr": c.addr4 = val; break;
				case "netmask":
					c.netmask4 = val;
					c.prefix4 = prefixFromNetmask(val);
					break;
				case "addr6": c.addr6 = val; break;
				case "prefix6": c.prefix6 = parseInt(val, c.prefix6); break;
				case "gateway4": c.gateway4 = val; break;
				case "gateway6": c.gateway6 = val; break;
				case "keepalive": c.keepalive = parseInt(val, c.keepalive); break;
				case "password": c.password = val; break;
				case "compress": c.compress = bool(val, c.compress); break;
				default: break; // local, pool_start, pool_end: server-only keys
			}
		}
		return c;
	}

	private static int parseInt(String s, int dflt) {
		try {
			return Integer.parseInt(s.trim());
		} catch (NumberFormatException e) {
			return dflt;
		}
	}

	/** Serialize back to a client.conf style file (also used by the export dialog). */
	public String toConf() {
		StringBuilder s = new StringBuilder();
		s.append("# RVPN Android client configuration\n");
		s.append("transport   = ").append(transport).append("          # udp or tcp\n");
		s.append("port        = ").append(port).append('\n');
		s.append("server      = ").append(server).append('\n');
		s.append("gateway4    = ").append(gateway4).append("    # empty = split tunnel\n");
		s.append("gateway6    = ").append(gateway6).append("    # empty = split tunnel\n");
		s.append("addr        = ").append(addr4).append('\n');
		s.append("netmask     = ").append(netmask4).append('\n');
		s.append("addr6       = ").append(addr6).append('\n');
		s.append("prefix6     = ").append(prefix6).append('\n');
		s.append("mtu         = ").append(mtu).append('\n');
		s.append("keepalive   = ").append(keepalive).append('\n');
		s.append("log_level   = ").append(logLevel).append('\n');
		s.append("compress    = ").append(compress ? "yes" : "no").append('\n');
		s.append("password    = ").append(password).append('\n');
		s.append("\n[format]\n");
		s.append("magic           = ").append(magic).append('\n');
		s.append("version         = ").append(version).append('\n');
		s.append("use_session     = ").append(yesNo(useSession)).append('\n');
		s.append("use_seq         = ").append(yesNo(useSeq)).append('\n');
		s.append("use_ts          = ").append(yesNo(useTs)).append('\n');
		s.append("use_payload_len = ").append(yesNo(usePayloadLen)).append('\n');
		s.append("little_endian   = ").append(yesNo(littleEndian)).append('\n');
		return s.toString();
	}

	private static String yesNo(boolean b) {
		return b ? "yes" : "no";
	}

	public byte[] magicBytes() {
		byte[] raw = magic == null ? new byte[0] : magic.getBytes(StandardCharsets.ISO_8859_1);
		if (raw.length > 8) raw = Arrays.copyOf(raw, 8);
		return raw;
	}
}
