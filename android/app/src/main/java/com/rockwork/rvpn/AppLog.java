package com.rockwork.rvpn;

import android.util.Log;

import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CopyOnWriteArrayList;

/** Tiny in-memory log bus shared by the VPN service and the UI. */
public final class AppLog {
	public interface Listener {
		void onLog(String line);
	}

	public static final int ERROR = 0, WARN = 1, INFO = 2, DEBUG = 3;

	private static final String TAG = "RVPN";
	private static final List<Listener> LISTENERS = new CopyOnWriteArrayList<>();
	private static final List<String> RECENT = new ArrayList<>();
	private static final SimpleDateFormat TIME = new SimpleDateFormat("HH:mm:ss", Locale.getDefault());

	private AppLog() {}

	public static void addListener(Listener l) {
		if (!LISTENERS.contains(l)) LISTENERS.add(l);
	}

	public static void removeListener(Listener l) {
		LISTENERS.remove(l);
	}

	public static void log(int level, String message) {
		String time;
		synchronized (TIME) {
			time = TIME.format(new Date());
		}
		String line = time + " " + tag(level) + " " + message;
		synchronized (RECENT) {
			RECENT.add(line);
			while (RECENT.size() > 200) RECENT.remove(0);
		}
		switch (level) {
			case ERROR: Log.e(TAG, message); break;
			case WARN: Log.w(TAG, message); break;
			case DEBUG: Log.d(TAG, message); break;
			default: Log.i(TAG, message); break;
		}
		for (Listener l : LISTENERS) l.onLog(line);
	}

	public static void v(int level, String fmt, Object... args) {
		log(level, String.format(Locale.getDefault(), fmt, args));
	}

	public static void debug(String fmt, Object... args) { v(DEBUG, fmt, args); }
	public static void info(String fmt, Object... args) { v(INFO, fmt, args); }
	public static void warn(String fmt, Object... args) { v(WARN, fmt, args); }
	public static void error(String fmt, Object... args) { v(ERROR, fmt, args); }

	public static boolean enabled(int level, int configured) {
		return level <= configured;
	}

	public static List<String> recent() {
		synchronized (RECENT) {
			return new ArrayList<>(RECENT);
		}
	}

	public static void clear() {
		synchronized (RECENT) {
			RECENT.clear();
		}
	}

	private static String tag(int level) {
		switch (level) {
			case ERROR: return "E";
			case WARN: return "W";
			case DEBUG: return "D";
			default: return "I";
		}
	}
}
