package com.rockwork.rvpn;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/** Same proof as common/util.c: SHA256(password || challenge). */
public final class Auth {
	private Auth() {}

	public static byte[] hash(String password, byte[] challenge) {
		try {
			MessageDigest md = MessageDigest.getInstance("SHA-256");
			md.update(password == null ? new byte[0] : password.getBytes(StandardCharsets.UTF_8));
			md.update(challenge, 0, Math.min(challenge.length, PacketCodec.RVPN_CHALLENGE_LEN));
			return md.digest();
		} catch (NoSuchAlgorithmException e) {
			throw new IllegalStateException("SHA-256 unavailable", e);
		}
	}
}
