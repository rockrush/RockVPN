# RockVPN 安卓客户端

基于上层目录 `client.c` 的协议实现，使用 Android 官方 `VpnService` API 建立 TUN 隧道。
支持 UDP / TCP、密码挑战认证（SHA-256(password || challenge)）、可配置的包头格式、
LZ4 压缩、保活/重连，以及全隧道 / 分流。

**设置页面可配置 `config/client.conf.example` 中的参数（`dev` 除外，Android 上不处理也不显示）**，
并支持粘贴 `client.conf` 内容导入、导出为 `client.conf` 文本。默认值就取自该示例文件。

## 与 client.c 的对应关系

| client.c / common | Android 实现 |
| --- | --- |
| `tun_open` / `tun_set_ipv4` / `tun_set_mtu` / 路由 | `RvpnVpnService.establishVpn()`（`VpnService.Builder`） |
| `open_link` / `tr_client_send` / `tr_client_recv` | `RvpnVpnService.openLink()`、`sendFrame()`、`recvFrame()`（DatagramSocket / Socket，TCP 4 字节长度分帧） |
| `send_hello` / `send_auth` / `handle_server` 状态机 | `RvpnVpnService.sendHello()` / `sendAuth()` / `handleServer()` |
| `packet.c` 编解码、`[format]` | `PacketCodec.java`（字节序、session/seq/ts/payload_len 开关、IPv6/压缩标志） |
| `util.c` 的 `auth_hash` | `Auth.java`（`MessageDigest SHA-256`） |
| `LZ4` 压缩 | `Lz4.java`（LZ4 block 格式，兼容 liblz4） |
| `config.c` / `client.conf.example` | `RvpnConfig.java` + `ConfigStore.java`（SharedPreferences，不含地址/路由项） |
| `client.c` 的 keepalive / 重连逻辑 | `RvpnVpnService.periodicWork()` |

## 编译

本机环境：Android Studio `/opt/Project/Downloads/android-studio/`，
SDK `/opt/Project/Downloads/android-sdk/`（已在 `local.properties` 中配置）。

```bash
cd android
./gradlew assembleDebug          # 输出 app/build/outputs/apk/debug/app-debug.apk
```

也可以直接用 Android Studio 打开 `android/` 目录后运行到手机/模拟器。

## 使用

1. 安装 APK，打开应用，点击「设置」：填写 server、port、transport、password、
   `[format]` 等；`transport` / `port` / `password` / `[format]` 必须与服务端一致。
2. VPN 虚拟地址、掩码/前缀和网关由服务端在 `AUTH_OK` 中下发，设置页不显示这些项；
   服务端网关为空表示该协议分流（只有 VPN 网段走隧道）。
3. 返回主界面点击「连接 VPN」，系统弹窗中授权建立 VPN。主界面实时显示日志与状态。
4. 需要粘贴配置时，在设置页点「导入配置」，把 `config/client.conf.example` 的内容贴进去，
   点「解析并填充」，再点「保存」。

## 平台差异与限制

- 数据本身不加密（与 `client.c` 一致）；认证只是共享密码挑战-响应，勿用于公网敏感数据。
- 配置项 `dev` 在 Android 上不处理也不在设置页显示；VPN 会话名固定为 `RockVPN`。
- `VpnService.Builder` 建立后不能修改地址和 MTU，所以客户端先认证、收到 `AUTH_OK`
  后再用服务端下发的地址/MTU 创建 TUN；后续重新认证时下发的变化只记录日志。
- Android 的 MTU 下限为 1280；配置的 `mtu` 低于该值时会提升到 1280。
- 与修改后的 `client.c` 一致，地址和路由信息全部来自服务端：`AUTH_OK` 在
  `hello_payload_t` 后附带 `route_payload_t`（网关/掩码/前缀）。客户端先完成认证，
  再用分配到的地址创建 TUN 并安装 IPv4 (`0.0.0.0/0`) / IPv6 (`::/0`) 默认路由；
  服务端网关为空则对应协议分流。
  IPv4 全隧道时使用隧道内公共 DNS `1.1.1.1` / `8.8.8.8`，避免底层私有 DNS
  （如路由器或模拟器地址）经隧道后不可达。
- 到服务端的流量不进入隧道：通过 `VpnService.protect(socket)` 实现，等价于 `client.c`
  中「保留一条经原网关到服务端 /32（或 /128）路由」的做法（API 33+ 还额外调用
  `excludeRoute`，按服务端地址族排除）。
- 需要通知权限（API 33+）才能在通知栏看到常驻隧道通知；未授予不影响 VPN 本身运行。
