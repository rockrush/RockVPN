package com.rockwork.rvpn;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;

import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InterruptedIOException;
import java.io.OutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

/* Uses VpnService (the platform's TUN device) and a UDP or TCP socket, and runs the HELLO / challenge / AUTH handshake. */
public class RvpnVpnService extends VpnService {
	public static final String ACTION_START = "com.rockwork.rvpn.START";
	public static final String ACTION_STOP = "com.rockwork.rvpn.STOP";

	private static final String CHANNEL_ID = "rvpn_tunnel";
	private static final int NOTIF_ID = 1;
	private static final int TR_MAX_FRAME = 70000;

	private static final int ST_INIT = 0, ST_HELLO_SENT = 1, ST_AUTH_SENT = 2, ST_CONNECTED = 3;

	private RvpnConfig cfg;
	private int logLevel = 2;
	private volatile boolean stopped;
	private final AtomicBoolean stopping = new AtomicBoolean(false);
	private Thread tunnelThread;
	private Thread tunThread;

	private ParcelFileDescriptor tunFd;
	private FileInputStream tunIn;
	private FileOutputStream tunOut;

	private DatagramSocket udp;
	private Socket tcp;
	private InputStream tcpIn;
	private OutputStream tcpOut;
	private final ByteArrayOutputStream tcpRx = new ByteArrayOutputStream();
	private final Object sendLock = new Object();
	private final AtomicInteger txSeq = new AtomicInteger();

	private int session;
	private int state = ST_INIT;
	private final byte[] challenge = new byte[PacketCodec.RVPN_CHALLENGE_LEN];
	private int mtu;
	private long lastAck;
	private long lastAction;
	private int warnedState = ST_CONNECTED;
	private volatile boolean linkDown;

	@Override
	public void onCreate() {
		super.onCreate();
		startForegroundNotification();
	}

	@Override
	public int onStartCommand(Intent intent, int flags, int startId) {
		String action = intent == null ? ACTION_START : intent.getAction();
		if (ACTION_STOP.equals(action)) {
			shutdown(VpnState.DISCONNECTED, null);
			return START_NOT_STICKY;
		}
		if (tunnelThread != null && tunnelThread.isAlive()) return START_STICKY;

		cfg = ConfigStore.load(this);
		logLevel = cfg.effectiveLogLevel();
		stopped = false;
		stopping.set(false);
		VpnState.set(VpnState.CONNECTING, "正在建立隧道");
		tunnelThread = new Thread(this::runTunnel, "rvpn-tunnel");
		tunnelThread.start();
		return START_STICKY;
	}

	@Override
	public void onDestroy() {
		shutdown(VpnState.DISCONNECTED, null);
		super.onDestroy();
	}

	@Override
	public void onRevoke() {
		dlog(AppLog.WARN, "VPN permission revoked");
		shutdown(VpnState.DISCONNECTED, "权限已被撤销");
		super.onRevoke();
	}

	/* ------------------------------------------------------------------ */
	/* Main loop (client.c: main)                                          */
	/* ------------------------------------------------------------------ */
	private void runTunnel() {
		try {
			session = (int) ((System.currentTimeMillis() / 1000) ^ android.os.Process.myPid());

			/* Connect and authenticate first: all local addresses, prefixes and
			 * gateways arrive in AUTH_OK, so the TUN can only be created after
			 * the server has assigned them. */
			if (openLink() == 0) {
				dlog(AppLog.INFO, "connecting to %s:%d/%s (auth %s)", cfg.server, cfg.port, cfg.isTcp() ? "tcp" : "udp",
					cfg.password.isEmpty() ? "disabled" : "enabled");
				dlog(AppLog.INFO, "waiting for server challenge...");
				VpnState.set(VpnState.CONNECTING, "等待服务端挑战");
				sendHello();
			} else {
				VpnState.set(VpnState.CONNECTING, "无法连接服务端，正在重试");
			}

			lastAction = System.currentTimeMillis();
			while (!stopped) {
				if (linkDown) {
					if (openLink() == 0) {
						dlog(AppLog.INFO, "link to %s:%d re-established", cfg.server, cfg.port);
						linkDown = false;
						state = ST_INIT;
						VpnState.set(VpnState.CONNECTING, "等待服务端挑战");
						sendHello();
						lastAction = System.currentTimeMillis();
					} else {
						Thread.sleep(1000);
					}
					continue;
				}

				byte[] frame;
				try {
					frame = recvFrame();
				} catch (IOException e) {
					if (stopped) break;
					dlog(AppLog.WARN, "receive failed: %s", message(e));
					linkDown = true;
					continue;
				}
				if (frame != null) handleServer(frame);
				periodicWork(System.currentTimeMillis());
			}
		} catch (InterruptedException e) {
			Thread.currentThread().interrupt();
		} catch (Exception e) {
			dlog(AppLog.ERROR, "tunnel error: %s", message(e));
			VpnState.set(VpnState.ERROR, message(e));
		} finally {
			shutdown(VpnState.DISCONNECTED, null);
			tunnelThread = null;
		}
	}

	private void periodicWork(long now) {
		int retry = cfg.keepalive > 0 ? cfg.keepalive : 5;
		if (now - lastAction < retry * 1000L) return;

		if (state == ST_CONNECTED) {
			if (cfg.keepalive > 0) {
				try {
					sendPacket(PacketCodec.PKT_KEEPALIVE, null, false);
				} catch (IOException e) {
					dlog(AppLog.WARN, "send KEEPALIVE failed: %s", message(e));
				}
				if (lastAck != 0 && now - lastAck >= retry * 3000L) {
					dlog(AppLog.WARN, "no keepalive reply from server - reconnecting");
					linkDown = true;
				}
			}
		} else {
			if (warnedState != state) {
				if (state == ST_HELLO_SENT) {
					dlog(AppLog.WARN, "no HELLO_ACK from %s:%d/%s - check that the server is running "
						+ "and transport/port match", cfg.server, cfg.port, cfg.isTcp() ? "tcp" : "udp");
				} else if (state == ST_AUTH_SENT) {
					dlog(AppLog.WARN, "no AUTH_OK - check password and [format] settings");
				}
				warnedState = state;
			}
			sendHello();
		}
		lastAction = now;
	}

	private void runTunReader() {
		byte[] buf = new byte[TR_MAX_FRAME];
		FileInputStream in = tunIn;
		if (in == null) return;
		while (!stopped) {
			try {
				int n = in.read(buf);
				if (n == 0) {
					try { Thread.sleep(10); } catch (InterruptedException e) { return; }
					continue;
				}
				if (n < 0) {
					if (!stopped) dlog(AppLog.ERROR, "TUN read returned EOF");
					return;
				}
				handleTun(buf, n);
			} catch (IOException e) {
				if (stopped) return;
				String msg = message(e);
				// Never let a transient "try again"/interrupt kill the TUN reader.
				if (e instanceof InterruptedIOException
						|| msg.contains("Try again")
						|| msg.contains("temporarily unavailable")
						|| msg.contains("Interrupted")) {
					try { Thread.sleep(10); } catch (InterruptedException ie) { return; }
					continue;
				}
				dlog(AppLog.ERROR, "TUN read: %s", msg);
				try { Thread.sleep(200); } catch (InterruptedException ie) { return; }
			}
		}
	}

	/* ------------------------------------------------------------------ */
	/* Handshake and packet handling (client.c)                           */
	/* ------------------------------------------------------------------ */
	private void sendHello() {
		try {
			byte[] payload = PacketCodec.helloPayload(null, null, cfg.mtu); // server assigns addresses
			sendPacket(PacketCodec.PKT_HELLO, payload, false);
			dlog(AppLog.DEBUG, "HELLO sent");
		} catch (IOException e) {
			dlog(AppLog.WARN, "send HELLO failed: %s", message(e));
		}
		state = ST_HELLO_SENT;
	}

	private void sendAuth() {
		try {
			byte[] proof = Auth.hash(cfg.password, challenge);
			sendPacket(PacketCodec.PKT_AUTH, PacketCodec.authPayload(proof), false);
			dlog(AppLog.DEBUG, "authentication response sent");
		} catch (IOException e) {
			dlog(AppLog.WARN, "send AUTH failed: %s", message(e));
		}
		state = ST_AUTH_SENT;
	}

	private void handleServer(byte[] frame) {
		PacketCodec.Decoded p = PacketCodec.decode(cfg, frame);
		if (p == null) {
			dlog(AppLog.DEBUG, "decode failed (%d bytes)", frame.length);
			return;
		}
		switch (p.type) {
			case PacketCodec.PKT_DATA:
				if (tunOut == null) {
					dlog(AppLog.DEBUG, "DATA received before TUN was established");
					break;
				}
				try {
					tunOut.write(p.payload);
				} catch (IOException e) {
					dlog(AppLog.ERROR, "TUN write: %s", message(e));
				}
				break;
			case PacketCodec.PKT_HELLO_ACK:
				if (state != ST_HELLO_SENT) {
					dlog(AppLog.DEBUG, "unsolicited HELLO_ACK ignored");
					return;
				}
				if (p.payload.length < 20) { // challenge[16] + mtu[2] + reserved[2]
					dlog(AppLog.WARN, "short HELLO_ACK");
					return;
				}
				System.arraycopy(p.payload, 0, challenge, 0, PacketCodec.RVPN_CHALLENGE_LEN);
				dlog(AppLog.INFO, "server challenge received, authenticating...");
				sendAuth();
				break;
			case PacketCodec.PKT_AUTH_OK:
				if (PacketCodec.parseHelloAck(p.payload) == null) {
					dlog(AppLog.WARN, "short AUTH_OK");
					return;
				}
				applyAssigned(PacketCodec.parseHelloAck(p.payload));
				if (state != ST_CONNECTED) {
					state = ST_CONNECTED;
					warnedState = ST_CONNECTED;
					lastAck = System.currentTimeMillis();
					dlog(AppLog.INFO, "connected to VPN server (authenticated)");
					VpnState.set(VpnState.CONNECTED, "已认证，隧道已建立");
				}
				break;
			case PacketCodec.PKT_AUTH_FAIL:
				if (state == ST_AUTH_SENT) {
					dlog(AppLog.ERROR, "authentication failed: check password");
					shutdown(VpnState.ERROR, "认证失败：请检查密码");
					return;
				}
				dlog(AppLog.INFO, "server requested re-authentication");
				state = ST_INIT;
				sendHello();
				break;
			case PacketCodec.PKT_KA_ACK:
				if (state == ST_CONNECTED) lastAck = System.currentTimeMillis();
				break;
			default:
				dlog(AppLog.DEBUG, "unhandled packet type %d", p.type);
				break;
		}
	}

	/** All VPN addresses/routes come from AUTH_OK, then the TUN is established. */
	private void applyAssigned(PacketCodec.HelloAck ack) {
		if (ack == null) return;
		cfg.applyAssigned(ack);
		dlog(AppLog.INFO, "server assigned IPv4 %s/%d, IPv6 %s/%d, MTU %d",
				cfg.addr4, cfg.prefix4, cfg.addr6.isEmpty() ? "none" : cfg.addr6,
				cfg.prefix6, cfg.mtu);
		dlog(AppLog.INFO, "server gateways: IPv4 %s, IPv6 %s",
				cfg.full4() ? cfg.gateway4 : "none", cfg.full6() ? cfg.gateway6 : "none");

		if (tunFd == null) {
			try {
				establishVpn();
				protectLink(); // now that a VPN exists, keep the tunnel socket outside it
				tunThread = new Thread(this::runTunReader, "rvpn-tun");
				tunThread.start();
			} catch (IOException e) {
				dlog(AppLog.ERROR, "cannot establish VPN: %s", message(e));
				shutdown(VpnState.ERROR, "无法建立 VPN 接口");
			}
		} else {
			dlog(AppLog.DEBUG, "re-auth completed; Android TUN addresses are fixed");
		}
	}

	private void protectLink() {
		if (udp != null && !protect(udp))
			dlog(AppLog.WARN, "protect(udp) failed");
		if (tcp != null && !protect(tcp))
			dlog(AppLog.WARN, "protect(tcp) failed");
	}

	private void handleTun(byte[] buf, int n) {
		if (state != ST_CONNECTED || linkDown) {
			dlog(AppLog.DEBUG, "not connected, dropping outgoing packet");
			return;
		}
		int version = (buf[0] & 0xf0) >>> 4;
		if (version != 4 && version != 6) {
			dlog(AppLog.DEBUG, "non-IP packet from TUN");
			return;
		}
		try {
			sendPacket(PacketCodec.PKT_DATA, Arrays.copyOf(buf, n), version == 6);
		} catch (IOException e) {
			dlog(AppLog.WARN, "send DATA failed: %s", message(e));
		}
	}

	/* ------------------------------------------------------------------ */
	/* Wire I/O                                                            */
	/* ------------------------------------------------------------------ */
	private void sendPacket(int type, byte[] payload, boolean ipv6) throws IOException {
		byte[] frame = PacketCodec.encode(cfg, type, session, txSeq.getAndIncrement(),
				System.currentTimeMillis() / 1000, ipv6, payload);
		if (frame == null) {
			dlog(AppLog.WARN, "packet encode failed (too large?)");
			return;
		}
		sendFrame(frame);
	}

	private void sendFrame(byte[] frame) throws IOException {
		synchronized (sendLock) {
			if (udp != null) {
				udp.send(new DatagramPacket(frame, frame.length));
			} else if (tcpOut != null) {
				byte[] len = new byte[] {
						(byte) (frame.length >>> 24), (byte) (frame.length >>> 16),
						(byte) (frame.length >>> 8), (byte) frame.length};
				tcpOut.write(len);
				tcpOut.write(frame);
				tcpOut.flush();
			} else {
				throw new IOException("no transport");
			}
		}
	}

	/** Returns null on timeout, throws on EOF/error. */
	private byte[] recvFrame() throws IOException {
		if (cfg.isTcp()) {
			if (tcpIn == null) return null;
			return recvTcpFrame();
		}
		DatagramSocket sock = udp;
		if (sock == null) return null;
		byte[] buf = new byte[TR_MAX_FRAME + 4];
		DatagramPacket dp = new DatagramPacket(buf, buf.length);
		try {
			sock.receive(dp);
		} catch (SocketTimeoutException e) {
			return null;
		} catch (SocketException e) {
			if (stopped) return null;
			throw e;
		}
		return dp.getLength() == 0 ? null : Arrays.copyOf(dp.getData(), dp.getLength());
	}

	private byte[] recvTcpFrame() throws IOException {
		InputStream in = tcpIn;
		if (in == null) return null;
		while (true) {
			byte[] acc = tcpRx.toByteArray();
			if (acc.length >= 4) {
				int len = ((acc[0] & 0xff) << 24) | ((acc[1] & 0xff) << 16) | ((acc[2] & 0xff) << 8) | (acc[3] & 0xff);
				if (len < 0 || len > TR_MAX_FRAME) throw new IOException("bad TCP frame length " + len);
				if (acc.length >= 4 + len) {
					byte[] frame = Arrays.copyOfRange(acc, 4, 4 + len);
					byte[] rest = Arrays.copyOfRange(acc, 4 + len, acc.length);
					tcpRx.reset();
					if (rest.length > 0) tcpRx.write(rest, 0, rest.length);
					return frame;
				}
			}
			byte[] chunk = new byte[8192];
			int n;
			try {
				n = in.read(chunk);
			} catch (SocketTimeoutException e) {
				return null;
			}
			if (n < 0) throw new EOFException("TCP connection closed");
			if (n > 0) tcpRx.write(chunk, 0, n);
		}
	}

	private int openLink() {
		closeLink();
		try {
			InetAddress host = InetAddress.getByName(cfg.server);
			if (cfg.isTcp()) {
				Socket s = new Socket();
				tcp = s;
				// A bare new Socket() has no OS fd (getInt$() == -1) until it is bound or connected, so protect() would fail.
				// Bind to an ephemeral local port first to create the fd, then protect before connect().
				s.bind(new InetSocketAddress(0));
				if (!protect(s)) {
					dlog(AppLog.WARN, "VpnService.protect(socket) failed; "
						+ "relying on excluded server route / disallowed self app");
				}
				s.setTcpNoDelay(true);
				s.setKeepAlive(true);
				s.connect(new InetSocketAddress(host, cfg.port), 8000);
				s.setSoTimeout(1000);
				tcpIn = s.getInputStream();
				tcpOut = s.getOutputStream();
				tcpRx.reset();
			} else {
				DatagramSocket s = new DatagramSocket();
				udp = s;
				if (!protect(s)) {
					dlog(AppLog.WARN, "VpnService.protect(datagram socket) failed; "
						+ "relying on excluded server route / disallowed self app");
				}
				s.connect(host, cfg.port);
				s.setSoTimeout(500);
			}
			return 0;
		} catch (Exception e) {
			closeLink();
			dlog(AppLog.ERROR, "cannot open %s connection to %s:%d: %s",
				cfg.isTcp() ? "TCP" : "UDP", cfg.server, cfg.port, message(e));
			linkDown = true;
			return -1;
		}
	}

	private void closeLink() {
		if (udp != null) { udp.close(); udp = null; }
		if (tcp != null) { try { tcp.close(); } catch (IOException ignored) {} tcp = null; }
		tcpIn = null;
		tcpOut = null;
		tcpRx.reset();
	}

	/* ------------------------------------------------------------------ */
	/* VpnService setup (client.c: tun_open + routes)                      */
	/* ------------------------------------------------------------------ */
	private void establishVpn() throws IOException {
		Builder b = new Builder();
		b.setSession("RockVPN");
		mtu = cfg.mtu;
		if (mtu < 1280) { // Android refuses tunnel MTUs below IPv6 minimum
			dlog(AppLog.WARN, "MTU %d raised to 1280 (Android minimum)", mtu);
			mtu = 1280;
		}
		b.setMtu(mtu);
		// We read the TUN with a blocking FileInputStream, so the fd must be blocking
		// (establish() returns a non-blocking fd by default).
		b.setBlocking(true);
		// Target Q+ marks VPNs as metered by default, which makes Play Store defer
		// downloads/updates; inherit meteredness from the underlying network instead.
		b.setMetered(false);

		// Keep this app's own traffic out of the tunnel so the tunnel socket can
		// never loop back into the TUN device even if protect() is unavailable.
		try {
			b.addDisallowedApplication(getPackageName());
		} catch (Exception e) {
			dlog(AppLog.WARN, "addDisallowedApplication(self): %s", message(e));
		}

		b.addAddress(cfg.addr4, cfg.prefix4);
		byte[] a6 = PacketCodec.parseIpv6(cfg.addr6);
		boolean haveIpv6 = a6 != null && (a6[0] != 0 || a6[1] != 0);
		if (haveIpv6) b.addAddress(cfg.addr6, cfg.prefix6);

		// Split tunnel always carries the VPN subnet; each address family gets its
		// own default route when the matching gateway is set (as in client.c).
		b.addRoute(network4(cfg.addr4, cfg.netmask4), cfg.prefix4);
		if (haveIpv6) b.addRoute(network6(cfg.addr6, cfg.prefix6), cfg.prefix6);
		boolean full4 = cfg.full4();
		boolean full6 = cfg.full6();
		if (full4) {
			b.addRoute("0.0.0.0", 0);
			// Without an explicit DNS server Android keeps using the underlying network's resolver
			// (often a private LAN/emulator address) and sends those queries into the tunnel,
			// where they cannot be reached. Use public resolvers reachable through the VPN instead.
			b.addDnsServer("1.1.1.1");
			b.addDnsServer("8.8.8.8");
		}
		if (full6) {
			if (haveIpv6) b.addRoute("::", 0);
			else dlog(AppLog.WARN, "gateway6 set but addr6 empty; IPv6 default route not added");
		}
		// Equivalent of client.c's /32 (or /128) route to the server via the original
		// gateway: keep the encapsulated traffic out of the tunnel. protect() also does this.
		if (Build.VERSION.SDK_INT >= 33) {
			try {
				InetAddress srv = InetAddress.getByName(cfg.server);
				boolean v6 = srv.getAddress().length == 16;
				if ((v6 && full6) || (!v6 && full4)) {
					b.excludeRoute(new android.net.IpPrefix(srv, v6 ? 128 : 32));
				}
			} catch (Exception e) { dlog(AppLog.WARN, "excludeRoute: %s", message(e)); }
		}

		tunFd = b.establish();
		tunIn = new FileInputStream(tunFd.getFileDescriptor());
		tunOut = new FileOutputStream(tunFd.getFileDescriptor());
		dlog(AppLog.INFO, "TUN established: %s/%d mtu %d routes v4=%s v6=%s",
			cfg.addr4, cfg.prefix4, mtu, full4 ? "full" : "split", full6 ? "full" : "split");
	}

	private static String network4(String addr, String netmask) throws IOException {
		byte[] a = InetAddress.getByName(addr).getAddress();
		byte[] m = InetAddress.getByName(netmask).getAddress();
		if (a.length != 4 || m.length != 4) throw new IOException("bad IPv4 address/netmask");
		byte[] n = new byte[4];
		for (int i = 0; i < 4; i++) n[i] = (byte) (a[i] & m[i]);
		return InetAddress.getByAddress(n).getHostAddress();
	}

	private static String network6(String addr, int prefix) throws IOException {
		byte[] a = InetAddress.getByName(addr).getAddress();
		if (a.length != 16) throw new IOException("bad IPv6 address");
		int full = prefix / 8, rem = prefix % 8;
		for (int i = 0; i < 16; i++) {
			if (i < full) continue;
			if (i == full && rem != 0) a[i] = (byte) (a[i] & (0xff << (8 - rem)));
			else a[i] = 0;
		}
		return InetAddress.getByAddress(a).getHostAddress();
	}

	private static String fmtIp4(int v) {
		return (v >>> 24) + "." + ((v >>> 16) & 0xff) + "." +
				((v >>> 8) & 0xff) + "." + (v & 0xff);
	}

	/* ------------------------------------------------------------------ */
	/* Lifecycle                                                          */
	/* ------------------------------------------------------------------ */
	private void shutdown(int finalState, String detail) {
		if (!stopping.compareAndSet(false, true)) return;
		stopped = true;
		dlog(AppLog.INFO, "client shutting down");
		closeLink();
		if (tunFd != null) {
			try { tunFd.close(); } catch (IOException ignored) {}
			tunFd = null;
		}
		if (tunThread != null) tunThread.interrupt();
		if (tunnelThread != null) tunnelThread.interrupt();
		VpnState.set(finalState, detail);
		stopForeground(true);
		stopSelf();
	}

	private void startForegroundNotification() {
		NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
		if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
			NotificationChannel ch = new NotificationChannel(CHANNEL_ID, "RockVPN 隧道", NotificationManager.IMPORTANCE_LOW);
			nm.createNotificationChannel(ch);
		}
		Intent i = new Intent(this, MainActivity.class);
		PendingIntent pi = PendingIntent.getActivity(this, 0, i,
				PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
		Notification.Builder builder = Build.VERSION.SDK_INT >= Build.VERSION_CODES.O
				? new Notification.Builder(this, CHANNEL_ID) : new Notification.Builder(this);
		Notification n = builder.setSmallIcon(R.drawable.ic_vpn).setContentTitle("RockVPN")
				.setContentText("VPN 隧道服务运行中").setContentIntent(pi).setOngoing(true).build();
		if (Build.VERSION.SDK_INT >= 34) {
			startForeground(NOTIF_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
		} else {
			startForeground(NOTIF_ID, n);
		}
	}

	private void dlog(int level, String fmt, Object... args) {
		if (AppLog.enabled(level, logLevel)) {
			AppLog.v(level, fmt, args);
		}
	}

	private static String message(Throwable t) {
		String m = t.getMessage();
		return m == null || m.isEmpty() ? t.getClass().getSimpleName() : m;
	}
}
