# RVPN

Linux 下基于 **TUN 设备** 的轻量级 VPN，传输层可配置为 **UDP 或 TCP**。
**数据不加密**，隧道内可同时承载 IPv4 和 IPv6 数据包，MTU 可调，
**数据包头部格式可通过配置灵活调整**，并且**建立连接时需要密码认证**
（挑战-响应，密码明文不上线）。

> 定位：网络编程 / 协议学习 / 实验环境。虽然握手有密码验证，但数据本身是明文，
> 且没有防重放/证书机制，请勿直接用于公网传输敏感数据。

---

## 特性

- TUN（三层）模式，直接封装原始 IP 包，因此 IPv4 / IPv6 通吃。
- **传输协议可选 UDP / TCP**（`transport = udp|tcp`），两端必须一致；服务端可接多个客户端。
- **密码认证**：服务端发随机挑战，客户端回复 `SHA256(password || challenge)`，
  密码本身不出现在网络上；内置零依赖 SHA-256。
- 数据不加密、零外部库（除 glibc）。
- MTU 可配置，服务端可在认证成功时下发 MTU 和地址。
- **数据包格式可配置**：magic、版本、是否携带 session / sequence / timestamp /
  payload 长度、字节序，全部由配置文件的 `[format]` 段决定；头部自带长度字段，
  便于扩展新字段。
- **LZ4 压缩可开关**：`compress = yes|no`，只在压缩后更小时才启用，压缩标记放在
  每个包里，因此两端开关不一致也能互通（关闭的一端仍能解压）。

---

## 编译与测试

```bash
make            # 生成 rvpn-server 和 rvpn-client
make test       # 包头格式 / 配置 / SHA-256 / 认证 / TCP 分帧单元测试
sudo make install   # 可选：安装到 /usr/local/sbin
```

需要 `/dev/net/tun`（`modprobe tun`），修改网络接口和路由需要 root 权限。
压缩功能依赖 `liblz4-dev`（Debian/Ubuntu：`sudo apt install liblz4-dev`），
Makefile 默认链接 `-llz4`。

---

## 快速开始

两端配置文件里的 `password` 必须一致；示例配置里是 `change-me-please`，
使用前请修改，并限制配置文件权限：

```bash
cp config/server.conf.example server.conf
cp config/client.conf.example client.conf
chmod 600 server.conf client.conf
```

> TUN 设备是非持久的：进程收到 SIGINT/SIGTERM 或正常退出时会自动删除 `rvpn`
> 接口，无需手动 `ip link del`。若存在旧版本留下的同名持久设备，打开时也会清除
> 其持久标记，退出时一并删除。

```bash
# 服务端（终端 1）
sudo ./rvpn-server server.conf

# 客户端（终端 2，另一台机器或 network namespace）
sudo ./rvpn-client client.conf
```

服务端 `password` 留空则关闭认证（兼容旧行为），此时客户端无需密码。

### 传输协议：UDP 或 TCP

两端 `transport` 配置必须一致：

```ini
transport = udp    # 或 tcp
```

- `udp`（默认）：每个 RVPN 包对应一个 UDP 数据报，无额外分帧开销；服务端按客户端
  UDP 地址识别会话。
- `tcp`：每个 RVPN 包前加 4 字节网络序长度做分帧。服务端为每个客户端保持一条 TCP
  连接；连接断开后客户端自动重连并重新走一遍认证握手。
- 两种模式使用相同的端口、密码、包格式和 MTU 语义（`mtu` 指隧道内 IP 包大小，
  TCP 的 4 字节分帧是其之外的开销）。下面的 nftables 规则对两种模式都适用。
- `server`（客户端）和 `local`（服务端）都支持 IPv4 / IPv6 字面地址。IPv6 示例：

  ```ini
  # 服务端
  local  = ::1
  # 客户端（同机测试）
  server = ::1
  ```

  也可写 ULA（如 `fd00:5256:504e::1`）或公网 IPv6。外层用 IPv6 时，客户端会
  单独添加一条到该 IPv6 服务端的 `/128` 路由（走原网关），再按 `gateway4` /
  `gateway6` 安装 IPv4 / IPv6 默认路由，避免封装流量回流进隧道。

### 数据压缩（LZ4）

两端配置：

```ini
compress = yes    # 或 no（默认）
```

- 开启后，发送端用 LZ4 压缩 RVPN 包的 payload；**只有压缩后更小才真正压缩**，
  否则发原始 payload，避免小包反而变大。
- 包头新增 `FLAG_COMPRESSED (0x20)` 标记，它是**逐包属性**，不属于 `[format]`
  的固定布局校验；因此一台开启、一台关闭也能互通，关闭的一端照样能解压对端
  发来的压缩包。
- 双向压缩需要两端都设为 `yes`。控制报文（HELLO/AUTH 等）也会被压缩，但它们
  很短，通常不会启用压缩。
- 调试时在 `log_level = 3` 下可以看到 `LZ4 compressed N -> M bytes`。

### 服务端网络设置（NAT / 转发，nftables）

先用 `ip -brief link` 确认外网接口名（下例为 `enp1s0`），然后开启内核转发：

```bash
sudo sysctl -w net.ipv4.ip_forward=1
sudo sysctl -w net.ipv6.conf.all.forwarding=1

# 持久化（重启后仍生效）
printf 'net.ipv4.ip_forward=1\nnet.ipv6.conf.all.forwarding=1\n' | \
  sudo tee /etc/sysctl.d/99-rvpn.conf
```

编辑 `config/nat.nft` 顶部的 `WAN_IF`（外网接口）、`TUN_IF` 和 VPN 网段，然后应用：

```bash
sudo nft -f config/nat.nft
sudo nft list ruleset          # 检查规则
```

`config/nat.nft` 的内容（同时支持 IPv4/IPv6，可重复执行，不会动其他 table）：

```nft
define WAN_IF   = enp1s0
define TUN_IF   = rvpn
define VPN4_NET = 10.8.0.0/24
define VPN6_NET = fd00:5256:504e::/64

add table inet rvpn
flush table inet rvpn

table inet rvpn {
    chain forward {
        type filter hook forward priority filter; policy accept;
        iifname $TUN_IF accept
        oifname $TUN_IF accept
    }

    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        oifname $WAN_IF ip  saddr $VPN4_NET masquerade
        oifname $WAN_IF ip6 saddr $VPN6_NET masquerade
    }
}
```

撤销规则：

```bash
sudo nft delete table inet rvpn
```

> 该规则集的 forward 链是 `policy accept`，只叠加转发许可和 NAT，不会破坏已有
> 防火墙策略。若要更严格，可把 forward 的 policy 改成 `drop`，并按需放行
> `ct state established,related accept`、SSH 等必要流量。

等价的一次性命令形式（不想用文件时使用）：

```bash
sudo nft add table inet rvpn
sudo nft 'add chain inet rvpn forward { type filter hook forward priority filter ; policy accept; }'
sudo nft 'add rule inet rvpn forward iifname rvpn accept'
sudo nft 'add rule inet rvpn forward oifname rvpn accept'
sudo nft 'add chain inet rvpn postrouting { type nat hook postrouting priority srcnat ; policy accept; }'
sudo nft 'add rule inet rvpn postrouting oifname enp1s0 ip saddr 10.8.0.0/24 masquerade'
sudo nft 'add rule inet rvpn postrouting oifname enp1s0 ip6 saddr fd00:5256:504e::/64 masquerade'
```

### 客户端路由（自动）

客户端认证成功后会自动安装 IPv4 **和 IPv6 全隧道**路由，无需手工执行 `ip route`：

1. 读取原有 IPv4/IPv6 默认路由的网关和出口接口；
2. 添加 `<server>/32`（或 IPv6 的 `/128`）`via <原网关> dev <原接口>`，保证发往
   VPN 服务端的封装流量不会被送进隧道形成环路；
3. 添加 `default via <gateway4> dev rvpn` 和 `default via <gateway6> dev rvpn`。
   虚拟地址、掩码/前缀以及网关都由服务端在 `AUTH_OK` 中下发（`hello_payload_t` 后
   追加 `route_payload_t`），**客户端配置里不再设置这些项**。新默认路由 metric 比
   原默认小 1，原默认保留作回退；若原默认 metric 为 0，则临时调高它并在退出时恢复。

> 因此像 `ping6 fd00:5256:504e::1`（隧道内地址）和 `ping6 <服务端公网 IPv6>`
> 都会经隧道转发。若客户端原本没有 IPv6 默认路由，以前会报 `Network is
> unreachable`，现在会安装经隧道的 IPv6 默认路由。

认证成功后客户端还会把 `/etc/resolv.conf` 临时改为 `nameserver 8.8.8.8`
（原文件或符号链接会备份为 `/etc/resolv.conf.rvpn-bak` /
`/etc/resolv.conf.rvpn-link`），进程退出时自动恢复；若没有写权限则保留原 DNS 并记录警告。

退出时按相反顺序删除这些路由并恢复原状：

```bash
ip route show default;      ip -6 route show default
ip route get <server-ip>;   ip -6 route get <server-ipv6>
```

若只想做分流（仅 VPN 网段走隧道），把**服务端**配置里的 `gateway4` 和 `gateway6`
留空即可跳过默认路由改动，然后手工添加：

```bash
sudo ip route  add 10.8.0.0/24 dev rvpn
sudo ip -6 route add fd00:5256:504e::/64 dev rvpn
```

> 两端 `mtu`、`transport` 和 `[format]` 必须一致；隧道内实际可用 IP 包大小 = MTU。
> 外层封装会带来额外开销，若底层链路 MTU 为 1500，建议隧道 MTU 设为 1400 或更小。

---

## 连接与密码认证流程

```
客户端                                      服务端
  |--- PKT_HELLO (请求的 IPv4/IPv6/MTU) ---->|
  |                                          | 分配临时槽位，生成 16 字节随机挑战
  |<-- PKT_HELLO_ACK (challenge, MTU) -------|
  |                                          |
  |  proof = SHA256(password || challenge)   |
  |--- PKT_AUTH (32 字节 proof) ------------>|
  |                                          | 用配置密码算期望值，常量时间比较
  |                                          | 通过则分配地址、标记 authenticated
  |<-- PKT_AUTH_OK (地址/掩码/前缀/MTU/网关) -|
  |                                          |
  |=== PKT_DATA (原始 IP 包) <==============>|
```

- 认证失败：服务端回 `PKT_AUTH_FAIL`，客户端报错退出（退出码 2）。
- 服务端重启或客户端槽位超时（180 秒无活动）：服务端对数据回 `PKT_AUTH_FAIL`，
  客户端自动重新开始握手。
- `KEEPALIVE` 用于维持 NAT 映射；服务端回 `KA_ACK`。客户端每 `keepalive` 秒发一次，
  若连续 **3 个周期**收不到回复就判定链路已死（典型场景：TCP 连接表面还是
  ESTABLISHED，但中间路径/NAT 已失效、对端已消失），自动重连并重新认证。
  未连接时客户端会周期性重发 `HELLO`。
- TCP  socket 另外开启了 `SO_KEEPALIVE`（空闲 30 秒、间隔 10 秒、3 次探测）和
  `TCP_NODELAY`，用于比应用层更早发现断链并降低隧道小包延迟。

> 说明：这是共享密钥式挑战-响应，密码明文不在网络上传输，但无法抵御针对捕获
> 报文的离线字典攻击。需要更强安全性应改用 TLS 等方案（那就不是"不加密"了）。

---

## 数据包格式

包头（整数字节序由 `[format].little_endian` 决定；示例配置为小端）：

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+---------------+---------------+---------------+---------------+
| magic "RVPN"                          (4 字节)               |
+---------------+---------------+---------------+---------------+
| version       | type          | flags         | hdr_len       |
+---------------+---------------+---------------+---------------+
| session_id (4)  [FLAG_SESSION]                                |
+---------------------------------------------------------------+
| sequence (4)    [FLAG_SEQ]                                    |
+---------------------------------------------------------------+
| timestamp (8)   [FLAG_TS]                                     |
+---------------------------------------------------------------+
| payload_len (2) [FLAG_PAYLOAD_LEN]                            |
+---------------------------------------------------------------+
| payload: 控制信息或原始 IPv4 / IPv6 数据包                    |
+---------------------------------------------------------------+
```

- `type`：`0=DATA 1=HELLO 2=HELLO_ACK 3=KEEPALIVE 4=ERROR
  5=AUTH 6=AUTH_OK 7=AUTH_FAIL 8=KA_ACK`
- `flags` 位：`0x01 session`、`0x02 seq`、`0x04 ts`、`0x08 payload_len`、
  `0x10 IPv6 payload`、`0x20 LZ4 compressed payload`
- `hdr_len` 让接收方无需预先知道格式即可定位 payload，也用于检测格式不匹配。
- 各控制报文的 payload 结构（IP 地址/MTU 字段固定为网络字节序，与包头字节序无关）
  定义在 `common/packet.h`：`hello_payload_t`、`challenge_payload_t`、
  `auth_payload_t`。

### 如何调整格式

直接改两端配置文件的 `[format]` 段，例如加时间戳、去掉 session、改成小端：

```ini
[format]
magic           = RVN2
version         = 2
use_session     = no
use_seq         = yes
use_ts          = yes
use_payload_len = yes
little_endian   = yes
```

只要两端一致即可通信。解码时会校验 magic、version 和 flags，格式不一致会直接
丢弃而不是错误解析。

### 如何新增字段

1. 在 `common/packet.h` 增加 `FLAG_*` 位，并在 `FLAG_KNOWN` 中加入；
2. 给 `packet_format_t` 增加开关，在 `common/config.c` 解析对应配置项；
3. 在 `common/packet.c` 的 `format_flags()`、`format_hdr_len()`、`packet_encode()`、
   `packet_decode()` 中按相同顺序读写该字段。

---

## 代码结构

```
server.c             UDP/TCP 多客户端服务端：握手 / 认证 / TUN↔传输层转发
client.c             客户端：握手 / 认证 / TUN↔传输层转发
common/util.*        日志、IP 解析、认证哈希、常量时间比较、随机数
common/sha256.*      零依赖 SHA-256
common/tun.*         TUN 设备创建与 IPv4/IPv6/MTU 配置
common/packet.*      可配置数据包格式的编码/解码（含 LZ4 压缩/解压）
common/transport.*   UDP/TCP 传输抽象（TCP 4 字节分帧、重连）
common/route.*       netlink 路由增删查（全隧道路由的自动安装/恢复）
common/config.*      配置文件解析
config/*.example     服务端 / 客户端示例配置
config/nat.nft       服务端 nftables NAT/转发规则
tests/test_packet.c  单元测试
```

## 已知限制

- 数据不加密、无防重放；认证为共享密码挑战-响应，无法抵御离线字典攻击。
- 密码以明文存放在配置文件中（请 `chmod 600`）。
- 仅支持 TUN（三层）；不支持以太网桥接（TAP）。
- UDP 模式按客户端地址识别会话，NAT 后地址变化会触发重新认证；TCP 模式连接
  断开后自动重连并重新认证。静默断链（无 FIN/RST）依赖 `KEEPALIVE`/`KA_ACK`
  检测，检测时间约为 `3 × keepalive`；若把 `keepalive` 设为 0，则只剩 TCP 层
  keepalive（约 60 秒）。
