package com.rockwork.rvpn;

import android.Manifest;
import android.app.Activity;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Typeface;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.text.method.ScrollingMovementMethod;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.HorizontalScrollView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

/** Main screen: connect / disconnect, settings entry and live log. */
public class MainActivity extends Activity {
	private static final int REQ_VPN_PREPARE = 1;
	private static final int REQ_NOTIFICATIONS = 2;

	private TextView statusView;
	private TextView summaryView;
	private TextView logView;
	private ScrollView logScroll;
	private Button connectButton;
	private Button disconnectButton;

	private final AppLog.Listener logListener = line -> runOnUiThread(() -> {
		logView.append(line);
		logView.append("\n");
		logScroll.post(() -> logScroll.fullScroll(View.FOCUS_DOWN));
	});

	private final VpnState.Listener stateListener = (state, detail) ->
			runOnUiThread(() -> updateState(state, detail));

	@Override
	protected void onCreate(Bundle savedInstanceState) {
		super.onCreate(savedInstanceState);
		buildUi();
		if (Build.VERSION.SDK_INT >= 33 &&
				checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
			requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, REQ_NOTIFICATIONS);
		}
		updateState(VpnState.get(), VpnState.detail());
		refreshSummary();
	}

	@Override
	protected void onResume() {
		super.onResume();
		AppLog.addListener(logListener);
		VpnState.addListener(stateListener);
		refreshSummary();
	}

	@Override
	protected void onPause() {
		AppLog.removeListener(logListener);
		VpnState.removeListener(stateListener);
		super.onPause();
	}

	private void buildUi() {
		LinearLayout root = new LinearLayout(this);
		root.setOrientation(LinearLayout.VERTICAL);
		root.setBackgroundColor(0xfff7f8fa);

		LinearLayout top = new LinearLayout(this);
		top.setOrientation(LinearLayout.VERTICAL);
		top.setPadding(dp(16), dp(16), dp(16), dp(8));
		top.addView(title("RockVPN", 22, true));

		statusView = title("", 17, true);
		statusView.setPadding(0, dp(12), 0, 0);
		top.addView(statusView);

		summaryView = title("", 13, false);
		summaryView.setTextColor(0xff555555);
		summaryView.setPadding(0, dp(4), 0, dp(10));
		top.addView(summaryView);

		HorizontalScrollView buttonsScroll = new HorizontalScrollView(this);
		LinearLayout buttons = new LinearLayout(this);
		buttons.setOrientation(LinearLayout.HORIZONTAL);
		connectButton = button("连接", v -> connect());
		disconnectButton = button("断开", v -> disconnect());
		buttons.addView(connectButton);
		buttons.addView(disconnectButton);
		buttons.addView(button("设置", v -> startActivity(new Intent(this, SettingsActivity.class))));
		buttons.addView(button("清空日志", v -> { AppLog.clear(); logView.setText(""); }));
		buttonsScroll.addView(buttons);
		top.addView(buttonsScroll);

		TextView help = title("首次连接需要授权建立 VPN。", 12, false);
		help.setTextColor(0xff777777);
		help.setPadding(0, dp(10), 0, 0);
		top.addView(help);
		root.addView(top);

		logScroll = new ScrollView(this);
		logScroll.setBackgroundColor(0xff101418);
		logScroll.setLayoutParams(new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));
		logView = new TextView(this);
		logView.setTextColor(0xffc8e6c9);
		logView.setTextSize(12);
		logView.setTypeface(Typeface.MONOSPACE);
		logView.setMovementMethod(new ScrollingMovementMethod());
		logView.setPadding(dp(10), dp(10), dp(10), dp(10));
		for (String line : AppLog.recent()) {
			logView.append(line);
			logView.append("\n");
		}
		logScroll.addView(logView);
		root.addView(logScroll);
		setContentView(root);
		Ui.fitSystemBars(this, root);
	}

	private void updateState(int state, String detail) {
		if (statusView == null) return;
		statusView.setText("状态：" + VpnState.describe(state) +
			(detail == null || detail.isEmpty() ? "" : "（" + detail + "）"));
		int color = state == VpnState.CONNECTED ? 0xff2e7d32 : state == VpnState.ERROR ? 0xffc62828 : 0xff1565c0;
		statusView.setTextColor(color);
		boolean active = state == VpnState.CONNECTING || state == VpnState.CONNECTED;
		if (connectButton != null) {
			connectButton.setVisibility(active ? View.GONE : View.VISIBLE);
		}
		if (disconnectButton != null) {
			disconnectButton.setVisibility(active ? View.VISIBLE : View.GONE);
		}
	}

	private void refreshSummary() {
		if (summaryView == null) return;
		RvpnConfig c = ConfigStore.load(this);
		summaryView.setText(String.format("服务端 %s:%d · %s · %s", c.server, c.port, c.isTcp() ? "TCP" : "UDP",
			c.isFullTunnel() ? "全隧道" : "分流"));
	}

	private void connect() {
		Intent prepare = VpnService.prepare(this);
		if (prepare != null) {
			startActivityForResult(prepare, REQ_VPN_PREPARE);
			return;
		}
		startVpn();
	}

	private void startVpn() {
		Intent i = new Intent(this, RvpnVpnService.class);
		i.setAction(RvpnVpnService.ACTION_START);
		if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) startForegroundService(i);
		else startService(i);
		Toast.makeText(this, "正在启动 VPN 服务", Toast.LENGTH_SHORT).show();
	}

	private void disconnect() {
		Intent i = new Intent(this, RvpnVpnService.class);
		i.setAction(RvpnVpnService.ACTION_STOP);
		startService(i);
	}

	@Override
	protected void onActivityResult(int requestCode, int resultCode, Intent data) {
		super.onActivityResult(requestCode, resultCode, data);
		if (requestCode == REQ_VPN_PREPARE) {
			if (resultCode == RESULT_OK) startVpn();
			else Toast.makeText(this, "未授予 VPN 权限", Toast.LENGTH_SHORT).show();
		}
	}

	@Override
	public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] results) {
		super.onRequestPermissionsResult(requestCode, permissions, results);
		if (requestCode == REQ_NOTIFICATIONS && results.length > 0 &&
				results[0] != PackageManager.PERMISSION_GRANTED) {
			Toast.makeText(this, "未授予通知权限，VPN 服务仍可运行", Toast.LENGTH_LONG).show();
		}
	}

	private TextView title(String text, float size, boolean bold) {
		TextView t = new TextView(this);
		t.setText(text);
		t.setTextSize(size);
		t.setTextColor(0xff202124);
		if (bold) t.setTypeface(null, Typeface.BOLD);
		t.setGravity(Gravity.START);
		return t;
	}

	private Button button(String text, View.OnClickListener l) {
		Button b = new Button(this);
		b.setText(text);
		b.setTextSize(13);
		b.setAllCaps(false);
		b.setOnClickListener(l);
		LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(
				ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
		p.setMargins(0, 0, dp(8), 0);
		b.setLayoutParams(p);
		return b;
	}

	private int dp(float v) {
		return (int) (v * getResources().getDisplayMetrics().density + 0.5f);
	}
}
