package com.rockwork.rvpn;

import android.content.Context;
import android.content.SharedPreferences;

/** Persists the settings page values between app launches. */
public final class ConfigStore {
	private static final String NAME = "rvpn_config";

	private ConfigStore() {}

	public static RvpnConfig load(Context ctx) {
		SharedPreferences p = ctx.getSharedPreferences(NAME, Context.MODE_PRIVATE);
		RvpnConfig c = RvpnConfig.exampleDefaults();
		c.transport = p.getString("transport", c.transport);
		c.port = p.getInt("port", c.port);
		c.server = p.getString("server", c.server);
		c.gateway4 = p.getString("gateway4", c.gateway4);
		c.gateway6 = p.getString("gateway6", c.gateway6);
		c.addr4 = p.getString("addr4", c.addr4);
		c.netmask4 = p.getString("netmask4", c.netmask4);
		c.prefix4 = p.getInt("prefix4", c.prefix4);
		c.addr6 = p.getString("addr6", c.addr6);
		c.prefix6 = p.getInt("prefix6", c.prefix6);
		c.mtu = p.getInt("mtu", c.mtu);
		c.keepalive = p.getInt("keepalive", c.keepalive);
		c.logLevel = p.getInt("log_level", c.logLevel);
		c.compress = p.getBoolean("compress", c.compress);
		c.password = p.getString("password", c.password);
		c.magic = p.getString("magic", c.magic);
		c.version = p.getInt("version", c.version);
		c.useSession = p.getBoolean("use_session", c.useSession);
		c.useSeq = p.getBoolean("use_seq", c.useSeq);
		c.useTs = p.getBoolean("use_ts", c.useTs);
		c.usePayloadLen = p.getBoolean("use_payload_len", c.usePayloadLen);
		c.littleEndian = p.getBoolean("little_endian", c.littleEndian);
		return c;
	}

	public static void save(Context ctx, RvpnConfig c) {
		SharedPreferences.Editor e = ctx.getSharedPreferences(NAME, Context.MODE_PRIVATE).edit();
		e.putString("transport", c.transport);
		e.putInt("port", c.port);
		e.putString("server", c.server);
		e.putString("gateway4", c.gateway4);
		e.putString("gateway6", c.gateway6);
		e.putString("addr4", c.addr4);
		e.putString("netmask4", c.netmask4);
		e.putInt("prefix4", c.prefix4);
		e.putString("addr6", c.addr6);
		e.putInt("prefix6", c.prefix6);
		e.putInt("mtu", c.mtu);
		e.putInt("keepalive", c.keepalive);
		e.putInt("log_level", c.logLevel);
		e.putBoolean("compress", c.compress);
		e.putString("password", c.password);
		e.putString("magic", c.magic);
		e.putInt("version", c.version);
		e.putBoolean("use_session", c.useSession);
		e.putBoolean("use_seq", c.useSeq);
		e.putBoolean("use_ts", c.useTs);
		e.putBoolean("use_payload_len", c.usePayloadLen);
		e.putBoolean("little_endian", c.littleEndian);
		e.apply();
	}
}
