package com.rockwork.rvpn;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.graphics.Typeface;
import android.os.Bundle;
import android.text.InputType;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Spinner;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;

public class SettingsActivity extends Activity {
	private EditText server, port, password;
	private EditText addr4, netmask4, gateway4, gateway6, addr6, prefix6;
	private EditText mtu, keepalive;
	private Spinner transport, logLevel;
	private Switch compress;
	private EditText magic, version;
	private Switch useSession, useSeq, useTs, usePayloadLen, littleEndian;

	private static final String[] TRANSPORTS = {"udp", "tcp"};
	private static final String[] LOG_LEVELS = {"0 - 错误", "1 - 警告", "2 - 信息", "3 - 调试"};

	@Override
	protected void onCreate(Bundle savedInstanceState) {
		super.onCreate(savedInstanceState);
		setTitle("RockVPN 客户端设置");
		LinearLayout root = new LinearLayout(this);
		root.setOrientation(LinearLayout.VERTICAL);
		root.setBackgroundColor(0xfff7f8fa);

		ScrollView scroll = new ScrollView(this);
		final LinearLayout form = new LinearLayout(this);
		form.setOrientation(LinearLayout.VERTICAL);
		form.setPadding(dp(16), dp(12), dp(16), dp(12));
		scroll.addView(form);
		root.addView(scroll, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));

		section(form, "连接");
		server = addEdit(form, "server  服务端地址", "", InputType.TYPE_CLASS_TEXT);
		port = addEdit(form, "port  端口", "", InputType.TYPE_CLASS_NUMBER);
		transport = addSpinner(form, "transport  传输协议", TRANSPORTS);
		password = addEdit(form, "password  共享密码", "", InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
		note(form, "transport / port / password 必须与服务端一致。密码明文不上线，仅发送 SHA-256(密码||挑战)。");

		section(form, " VPN 地址与路由 ");
		addr4 = addEdit(form, "addr  虚拟 IPv4", "", InputType.TYPE_CLASS_TEXT);
		netmask4 = addEdit(form, "netmask  IPv4 掩码", "", InputType.TYPE_CLASS_TEXT);
		gateway4 = addEdit(form, "gateway4  IPv4 VPN 网关", "", InputType.TYPE_CLASS_TEXT);
		gateway6 = addEdit(form, "gateway6  IPv6 VPN 网关", "", InputType.TYPE_CLASS_TEXT);
		addr6 = addEdit(form, "addr6  虚拟 IPv6（可留空）", "", InputType.TYPE_CLASS_TEXT);
		prefix6 = addEdit(form, "prefix6  IPv6 前缀长度", "", InputType.TYPE_CLASS_NUMBER);
		note(form, "gateway4 / gateway6 留空 = 对应协议分流；非空（如 10.8.0.1 / fd00:5256:504e::1）= 全隧道。");

		section(form, " 隧道参数 ");
		mtu = addEdit(form, "mtu  隧道 MTU", "", InputType.TYPE_CLASS_NUMBER);
		keepalive = addEdit(form, "keepalive  保活间隔（秒，0 关闭）", "", InputType.TYPE_CLASS_NUMBER);
		logLevel = addSpinner(form, "log_level  日志级别", LOG_LEVELS);
		compress = addSwitch(form, "compress  LZ4 压缩");

		section(form, " 数据包格式 [format] ");
		magic = addEdit(form, "magic  包头魔数", "", InputType.TYPE_CLASS_TEXT);
		version = addEdit(form, "version  版本号", "", InputType.TYPE_CLASS_NUMBER);
		useSession = addSwitch(form, "use_session  携带 session id");
		useSeq = addSwitch(form, "use_seq  携带序号");
		useTs = addSwitch(form, "use_ts  携带时间戳");
		usePayloadLen = addSwitch(form, "use_payload_len  携带载荷长度");
		littleEndian = addSwitch(form, "little_endian  小端字节序");
		note(form, "[format] 的每一项都必须与服务端完全一致，否则包会被丢弃。");

		LinearLayout actions = new LinearLayout(this);
		actions.setOrientation(LinearLayout.HORIZONTAL);
		actions.addView(button("保存", v -> save()));
		actions.addView(button("导入配置", v -> importConfig()));
		actions.addView(button("导出配置", v -> exportConfig()));
		actions.addView(button("示例默认值", v -> {
			fill(RvpnConfig.exampleDefaults());
			Toast.makeText(this, "已填充示例默认值，点击保存生效", Toast.LENGTH_SHORT).show();
		}));
		actions.addView(button("返回", v -> finish()));
		form.addView(actions);

		fill(ConfigStore.load(this));
		setContentView(root);
		Ui.fitSystemBars(this, root);
	}

	private void fill(RvpnConfig c) {
		server.setText(c.server);
		port.setText(String.valueOf(c.port));
		password.setText(c.password);
		addr4.setText(c.addr4);
		netmask4.setText(c.netmask4);
		gateway4.setText(c.gateway4);
		gateway6.setText(c.gateway6);
		addr6.setText(c.addr6);
		prefix6.setText(String.valueOf(c.prefix6));
		mtu.setText(String.valueOf(c.mtu));
		keepalive.setText(String.valueOf(c.keepalive));
		transport.setSelection(c.isTcp() ? 1 : 0);
		logLevel.setSelection(Math.max(0, Math.min(3, c.logLevel)));
		compress.setChecked(c.compress);
		magic.setText(c.magic);
		version.setText(String.valueOf(c.version));
		useSession.setChecked(c.useSession);
		useSeq.setChecked(c.useSeq);
		useTs.setChecked(c.useTs);
		usePayloadLen.setChecked(c.usePayloadLen);
		littleEndian.setChecked(c.littleEndian);
	}

	/** Validate numeric fields; invalid values keep the previous saved value. */
	private RvpnConfig collect() {
		RvpnConfig c = ConfigStore.load(this);
		c.server = text(server, c.server);
		c.port = number(port, c.port, "port");
		c.transport = TRANSPORTS[Math.max(0, transport.getSelectedItemPosition())];
		c.password = text(password, c.password);
		c.addr4 = text(addr4, c.addr4);
		c.netmask4 = text(netmask4, c.netmask4);
		c.applyNetmask(c.netmask4);
		c.gateway4 = text(gateway4, c.gateway4);
		c.gateway6 = text(gateway6, c.gateway6);
		c.addr6 = text(addr6, c.addr6);
		c.prefix6 = number(prefix6, c.prefix6, "prefix6");
		c.mtu = number(mtu, c.mtu, "mtu");
		c.keepalive = number(keepalive, c.keepalive, "keepalive");
		c.logLevel = logLevel.getSelectedItemPosition();
		c.compress = compress.isChecked();
		c.magic = text(magic, c.magic);
		c.version = number(version, c.version, "version");
		c.useSession = useSession.isChecked();
		c.useSeq = useSeq.isChecked();
		c.useTs = useTs.isChecked();
		c.usePayloadLen = usePayloadLen.isChecked();
		c.littleEndian = littleEndian.isChecked();
		return c;
	}

	private void save() {
		ConfigStore.save(this, collect());
		Toast.makeText(this, "配置已保存", Toast.LENGTH_SHORT).show();
		finish();
	}

	private void importConfig() {
		EditText box = new EditText(this);
		box.setHint("在此粘贴 client.conf 内容");
		box.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_MULTI_LINE);
		box.setMinLines(12);
		box.setGravity(Gravity.TOP | Gravity.START);
		box.setText(RvpnConfig.exampleDefaults().toConf());
		new AlertDialog.Builder(this).setTitle("导入配置（client.conf）").setView(box)
				.setPositiveButton("解析并填充", (d, w) -> {
					RvpnConfig parsed = RvpnConfig.parse(box.getText().toString());
					fill(parsed);
					Toast.makeText(this, "已填充，点击保存生效", Toast.LENGTH_SHORT).show();
				})
				.setNegativeButton("取消", null)
				.show();
	}

	private void exportConfig() {
		TextView box = new TextView(this);
		box.setText(collect().toConf());
		box.setTextSize(12);
		box.setTypeface(Typeface.MONOSPACE);
		box.setPadding(dp(12), dp(12), dp(12), dp(12));
		new AlertDialog.Builder(this).setTitle("导出配置（client.conf）").setView(box)
				.setPositiveButton("复制到剪贴板", (d, w) -> {
					ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
					cm.setPrimaryClip(ClipData.newPlainText("client.conf", box.getText()));
					Toast.makeText(this, "已复制", Toast.LENGTH_SHORT).show();
				})
				.setNegativeButton("关闭", null)
				.show();
	}

	private static String text(EditText e, String dflt) {
		String s = e.getText().toString().trim();
		return s.isEmpty() ? dflt : s;
	}

	private int number(EditText e, int dflt, String name) {
		String s = e.getText().toString().trim();
		try {
			return Integer.parseInt(s);
		} catch (NumberFormatException ex) {
			Toast.makeText(this, name + " 需填写数字，已保留原值", Toast.LENGTH_SHORT).show();
			e.setText(String.valueOf(dflt));
			return dflt;
		}
	}

	private void section(LinearLayout parent, String name) {
		TextView t = new TextView(this);
		t.setText(name);
		t.setTextSize(15);
		t.setTypeface(null, Typeface.BOLD);
		t.setTextColor(0xff1565c0);
		t.setPadding(0, dp(16), 0, dp(4));
		parent.addView(t);
	}

	private void note(LinearLayout parent, String text) {
		TextView t = new TextView(this);
		t.setText(text);
		t.setTextSize(12);
		t.setTextColor(0xff777777);
		t.setPadding(0, dp(2), 0, dp(6));
		parent.addView(t);
	}

	private EditText addEdit(LinearLayout parent, String label, String value, int inputType) {
		TextView l = new TextView(this);
		l.setText(label);
		l.setTextSize(13);
		l.setTextColor(0xff333333);
		l.setPadding(0, dp(6), 0, 0);
		parent.addView(l);
		EditText e = new EditText(this);
		e.setInputType(inputType);
		e.setText(value);
		e.setSingleLine(true);
		parent.addView(e);
		return e;
	}

	private Spinner addSpinner(LinearLayout parent, String label, String[] items) {
		TextView l = new TextView(this);
		l.setText(label);
		l.setTextSize(13);
		l.setTextColor(0xff333333);
		l.setPadding(0, dp(6), 0, 0);
		parent.addView(l);
		Spinner s = new Spinner(this);
		ArrayAdapter<String> a = new ArrayAdapter<>(this, android.R.layout.simple_spinner_item, items);
		a.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
		s.setAdapter(a);
		parent.addView(s);
		return s;
	}

	private Switch addSwitch(LinearLayout parent, String label) {
		return addSwitch(parent, label, false); // real value applied by fill()
	}

	private Switch addSwitch(LinearLayout parent, String label, boolean checked) {
		Switch s = new Switch(this);
		s.setText(label);
		s.setTextSize(13);
		s.setChecked(checked);
		s.setPadding(0, dp(8), 0, dp(8));
		parent.addView(s);
		return s;
	}

	private Button button(String text, View.OnClickListener l) {
		Button b = new Button(this);
		b.setText(text);
		b.setTextSize(12);
		b.setAllCaps(false);
		b.setOnClickListener(l);
		LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(
			ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
		p.setMargins(0, dp(8), dp(8), dp(8));
		b.setLayoutParams(p);
		return b;
	}

	private int dp(float v) {
		return (int) (v * getResources().getDisplayMetrics().density + 0.5f);
	}
}
