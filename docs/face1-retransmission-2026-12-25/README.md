# face1.cloud.sh.gov.cn:18108 慢响应 — F50 4G 路径抓包与 TCP 重传

日期: 2026-12-25（CST）
目标: `https://face1.cloud.sh.gov.cn:18108/livingdetection/gateway`
解析: `face1.cloud.sh.gov.cn` → **220.196.240.59**, 端口 18108

## 结论

- 110 次 GET 全部返回 **HTTP 500**（body「服务器内部出现错误，请稍后再试」，45 字节）。
- 100 条连接里 **17 条（17%）有 TCP 重传**，共 24 次（24 / 2038 个发送段 ≈ 1.2%）。
  重传间隔 63~480 ms（中位 261 ms），是 RTO 超时重传，不是 3 个 dup ACK 的快重传。
- 有重传的连接，SYN 到最后一段 513~990 ms（中位 ~800 ms）；没有重传的中位 374 ms。
- 重传集中在 TLS 握手阶段和连接收尾：
  客户端→服务器：数据 6、ACK 4；服务器→客户端：数据 4、ACK 2、FIN 8。
- 同一时间在防火墙抓包也看到向 220.196.240.59 的重传 → 不是 F50/4G 独有的问题；
  但一端抓包定位不了丢在哪一段（无线 / 核心网 / 服务器侧）。

## 环境

```
PC ──WiFi (5 GHz, ch36)──> F50 (Debian 13, kernel 5.4.254-gb50db5b6224c)
                            └─ sipa_eth0 (4G, 中国联通 46001, 注册在 5G)
                               ──> 220.196.240.59:18108
```

- F50 在热点模式（5 GHz，channel 36，80 MHz）。
- DNS 走 F50（192.168.77.1）→ 220.196.240.59。
- 只在 F50 一端抓包。

## 方法

```
# F50 上（tcpdump 4.99.5，apt 装的）
tcpdump -i any -s 0 -w /tmp/face1.pcap  'tcp port 18108'     # 10 个请求
tcpdump -i any -s 0 -w /tmp/face1b.pcap 'tcp port 18108'     # 100 个请求
```

- `-i any` 会在 wlan0 / br-lan / sipa_eth0 各抓一份同一个包（有时同一接口也出现两次）。
  分析只用 **ifindex 13 = sipa_eth0**（NAT 后的 WAN 侧，单向抓包、无 LAN 侧重复）。
- 去重/判重传：按 (5-tuple, seq, flags, payload len) 分组，同一组的多个时间戳按 50 ms 聚类：
  - 间隔 < 50 ms → 同一份包的多次抓取（抓包重复）；
  - 间隔 ≥ 50 ms → 重传。
- 脚本在本目录（纯 struct 解析 pcap，无第三方依赖；PC 上 scapy 太慢，放弃）。
- curl 循环：`curl -sS -o NUL -w "%{http_code};%{time_namelookup};%{time_connect};%{time_appconnect};%{time_starttransfer};%{time_total};%{size_download}"`，每条新 TCP 连接。

## 结果

### HTTP（curl）

| run | 时间 | 请求数 | 结果 | 总耗时 |
|---|---|---|---|---|
| 1 | 17:41:14–16 | 10 | 全部 500 | 0.112–0.270 s |
| 2 | 17:50:01–41 | 100 | 全部 500 | min 0.101 / 中位 0.371 / p95 0.760 / max 0.899 s |

- 500 的 body：`服务器内部出现错误，请稍后再试`（45 B，`text/plain;charset=UTF-8`）。
- 17:39:58 的第一次探测（冷）：DNS 139 ms，TCP connect 210 ms，TLS 1493 ms，总 1538 ms；
  之后 DNS ~5 ms，connect 30–130 ms，TLS 60–500 ms（波动主要来自 TLS 握手）。

### TCP，WAN 侧（100 连接 / 约 40 秒）

- SYN 重传 0；乱序 0；干净的 dup ACK 8（8 条连接）。
- **24 次重传，落在 17/100 条连接上（17%）**；发送段 2038 个 → 重传率 1.2%。

| 方向 | data | ACK | FIN |
|---|---|---|---|
| 客户端 → 服务器 | 6 | 4 | 0 |
| 服务器 → 客户端 | 4 | 2 | 8 |

- 重传间隔 (ms): 63, 64, 128, 160, 192, 205, 207, 239, 245, 256, 256, 257, 261, 302, 352, 354, 364, 384, 384, 414, 447, 447, 480, 480（中位 261）
- 重传的数据段：客户端→服务器 207 B（TLS ClientHello）、142 B、290 B；服务器→客户端 212 B（ServerHello）、1380 B、290 B
- 连接时长（SYN 到最后一个包）：有重传 513–990 ms（中位 ~800），无重传中位 374 ms

### 第一轮（10 个请求的小样本）

- 全部 500，总耗时 0.112–0.270 s。
- 只有 2 次重传：2 条连接的服务器 FIN 重传（间隔 205 ms / 224 ms），没有数据重传。

### 对照

- 同一时间防火墙抓包也看到向 220.196.240.59 的重传（用户反馈）。
- 从 F50 直接 `ping 220.196.240.59` 是 100% 丢包（ICMP 被过滤），不能用来测丢包。

## 解读

- 4G 链路有丢包，集中在 TLS 握手和连接关闭阶段；约 1/6 的连接会丢一个段并等一个 RTO（0.2~0.5 s），
  p95 总耗时 0.76 s —— 与「响应慢」一致。
- F50 侧和防火墙侧都看到重传 → 更像丢包发生在两条路径的公共部分（服务器出口 / 政务云一侧），
  但只有一端抓包不能定论。
- GET 一直 500，测到的是 500 的响应时间；真实业务请求（带参数/鉴权）的时延需要样例再测。

## 后续建议

1. 在防火墙内侧的主机上、同一时间做同样的 100 次 curl + 防火墙抓包，比较重传率/方向/类型。
2. 如有条件，在 220.196.240.59 那侧（或其网关）抓包，确认丢包方向。
3. 给一个真实业务请求（带参数/鉴权）的样例，再测真实时延。
4. 若要单独评估 F50 4G 路径，换另一个网络（或另一张卡）做相同测试对比。

## 文件

- `face1.pcap` — 第一轮 10 个请求（17:41）
- `face1b.pcap` — 第二轮 100 个请求（17:50）
- `curl_times.csv` — 100 次 curl 分段计时：`i;t;code;dns;conn;tls;start;total;size`
- `wan_retrans_clean.py` — 列出 WAN 侧重传事件（50 ms 聚类）
- `wan_retrans_summary.py` — 按方向/类型统计 + 延迟分布（读 `face1b.pcap`）
- `wan_port_retx.py` — 重传映射到客户端端口、比较有/无重传的连接时长
- `retx_ratio.py` — 发送段总数与重传率
- `dupacks_clean.py` — 干净 dup ACK 计数
- `detail_9787.py` — 一条连接的逐包明细示例

## 附：同日 F50 上的其它记录（与本测试无直接关系）

- 5 GHz 热点已修回：把 `regulatory.db` 塞进 boot 镜像的 initramfs（`boot_b`），
  `iw reg get` 从 country 00 变成 CN/TR，热点 channel 36（5180 MHz，80 MHz，802.11ac）。
- 4G 的 PDP context 一天掉了 27 次（`mobile data lost (modem reset or detached)`）：
  每次 `AT+CGACT?` 不再 active → 重拨拿新 IP（10.x.x.x/8）；伴随 SIPA `node transfer err = 12 retry_cnt = 10`
  刷屏，01:01–01:03 那次爆到 2974 条后系统重启；01:03 和 01:06 各重启一次，之后 wifi-client
  连回 exdream，热点消失。
- 12-23 的 speedtest 中途断线：是 PC 上的 `wifi-auto.ps1 -Watch` 守护每 ~8 s 检查「是不是 exdream」
  把热点连接踢掉（已改成看到热点就不动）。
