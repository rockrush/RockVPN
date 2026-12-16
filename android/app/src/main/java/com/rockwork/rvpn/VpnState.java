package com.rockwork.rvpn;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

/** Current connection state, observed by MainActivity. */
public final class VpnState {
	public interface Listener {
		void onState(int state, String detail);
	}

	public static final int DISCONNECTED = 0;
	public static final int CONNECTING = 1;
	public static final int CONNECTED = 2;
	public static final int ERROR = 3;

	private static final List<Listener> LISTENERS = new CopyOnWriteArrayList<>();
	private static volatile int state = DISCONNECTED;
	private static volatile String detail = "";

	private VpnState() {}

	public static void set(int s, String d) {
		state = s;
		detail = d == null ? "" : d;
		for (Listener l : LISTENERS) l.onState(state, detail);
	}

	public static int get() { return state; }
	public static String detail() { return detail; }

	public static void addListener(Listener l) {
		if (!LISTENERS.contains(l)) LISTENERS.add(l);
	}

	public static void removeListener(Listener l) {
		LISTENERS.remove(l);
	}

	public static String describe(int s) {
		switch (s) {
			case CONNECTING: return "连接中";
			case CONNECTED: return "已连接";
			case ERROR: return "错误";
			default: return "未连接";
		}
	}
}
