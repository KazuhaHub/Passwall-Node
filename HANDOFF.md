# Passwall-Node 交接文档

> 你接手的是**一个由外部控制面驱动的 xray / sing-box 节点后端**。
> 控制面（[Passwall-Sub-Panel](https://github.com/KazuhaHub/Passwall-Sub-Panel)）决定一切，本项目只执行和上报。
>
> **设计记录不在这个仓库**,在 PSP 的 `docs/psp-node-agent.md`（为什么这样定）
> 和 `docs/psp-node-plan.md`（做什么、什么顺序）。本文档只讲**这个仓库**的事。

## 1. 现在有什么（B1 / B2 / C2 / B3-Xray / B3-sing-box 已完成，2026-09-11）

**安装反馈简化（v0.0.1-beta4，2026-09-12）**：私有 Linux／systemd 安装器按六阶段输出
环境检查、身份检查、精确版本下载、校验、安装与启动反馈；仅 TTY 显示下载进度条。
失败指出阶段，匹配重装明确说明保留身份／状态并跳过下载；启动检查有时限且要求 active／running／
非零 PID，完成提示只确认 agent 进程，不确认 PSP 同步、代理内核或真实代理可用。
保留原来的固定凭据、精确版本及不升级语义，新依赖为 Linux coreutils timeout 与 sleep。
跨仓发布仍须先发布本版 PN，通过两架构正式安装包／容器验收，再由 PSP 更新精确依赖与审核目录。
本地隔离 shell／PTY、全量 Go 与 race 测试覆盖阶段失败、延迟启动及身份保留；真实 systemd
验收仅运行在一次性 GitHub-hosted Linux VM，并明确校验阶段反馈，不输出私有安装内容。
本版不改协议、schema 9 或核心目录，不自动升级已有节点，也不操作线上部署。

**托管中转·隧道（2026-11-16，开发分支）**：配置流新增 `Transit.LinksIn`（出口端）、`LinksOut`
（入口端）与 `Egress`（入口端监听器→链路），能力 `transit.link.v1`，两种内核都声明。链路协议为
SS-2022 或 VLESS+REALITY；REALITY 私钥只下发给出口。出口端链路入站与转发一样排在路由最前、不进策略。
入口端把策略里所有"放行"（`direct` 与仅记录的 `psp-watch-*`）按出口分组拆开：本机组保持原规则、
限定为本机组入站；每个链路组得到一份限定为其入站、指向链路的副本（Xray 规则标签加 `~lnk_<id>`，
仅记录规则改走 `psp-watch-<规则>~lnk_<id>`，这是一个以链路为 `dialerProxy` 的 freedom 出站，审计
接收端剥掉后缀找回规则）；阻断规则不拆；每个链路组最后加一条兜底到链路。拆分不改变任何判定结果。
出口不可达时连接失败，**不回退本机出口**。REALITY 链路入站与用户 REALITY 入站走同一个客户端兼容
闸门：受限版本（如 26.9.9）拒绝该链路对象。真实内核矩阵（入口/出口 × Xray/sing-box × 两种协议，
共 8 组）覆盖 TCP、UDP、入口阻断仍生效与出口停止后不回退；变异测试确认去掉拆分会被抓到。
Xray 统计链路流量（出口用入站统计，入口用仅在入口开启的出站统计）；sing-box 由连接账本计量：出口按入站标签
`transit-lnk_<id>`，入口按用户连接的出站标签（连接 `outbound` 等于该链路出站）把同一份增量同时记到用户与链路上。

**审计命中带出口（2026-11-16，开发分支）**：能力 `audit.hits.egress.v1`，与 `audit.hits.v1` 同条件
声明（审计接收端在监听）。策略的 `audit_egress`（PSP 只对声明了该能力、跑 Xray、有出口绑定且开了
采集的节点置位）为真时，Xray 入口把**阻断规则也按出口拆开**（`applyEgress(..., splitBlocks)`）：本机组
保持原规则，每个链路组一份副本，规则标签加 `~lnk_<id>`，出站为 `psp-deny-<规则>~lnk_<id>`（每个
（规则, 链路）一个 blackhole，域名半条与地址半条共用）；副本复制原规则，webhook 随之而来，判定与顺序
不变。接收端在启用时把 `~` 后的后缀作为 `AuditHit.Egress`（阻断与仅记录都带；无后缀为空，表示本机出口），
并计入聚合键与试用行的键，因此同一规则经两条链路是两行。后缀不是本部署 `Transit.LinksOut` 里的链路
→ 记为 unmatched 并丢弃。关闭时行为与以前完全一致（仍剥后缀）。出口开关与链路集合随花名册快照一起
下发（部署的与暂存的各带各的，规则在暂存里就用暂存的）。无隧道时开关开或关输出逐字节相同；sing-box
不记命中，不动。真实内核测试会把 Xray 实际发出的第一条 webhook 原文打到日志里（`t.Logf`），用来确认
它是否带入站标签。

**链路质量自测（2026-11-16，开发分支）**：能力 `transit.probe.v1`（`staticCapabilities` 静态声明，两种内核都有），
配置流 `Transit.Probe`（间隔 30..3600 秒、单次超时 500..10000 毫秒、`link_url`、要测的转发及方法），结果经
全量报告的 `NodeReport.Probes` 上送，部分报告不带；没有声明能力就不发（`ReportBuilder.Probes`，与计数同一套
门），结果先单独过 `ValidateProbeResults`，不合格整体丢弃而不拖垮报告。**测的链路恰好是 `LinksOut`**。
- **端到端（`e2e`）经过内核**：`PlanTransit` 为每条出站链路在 `127.0.0.1:31000-31999` 里确定性分配一个环回端口
  （以链路键哈希起点线性探测，避开本次编译已知的全部绑定与核心 API 地址；起点相同的两条链路按键序先到先得，所以增删别的链路在撞起点时仍可能挪动端口）。Xray 编出
  环回 `dokodemo-door`，sing-box 编出 `direct` 入站加 `override_address/port`，目标固定为 `link_url` 的
  主机:端口（缺省 443/80）。入站标签 `transit-probe-<lnk>`（前缀 `core.ProbeTagPrefix`，不是 `transit-lnk_`），
  无用户，一条路由规则**排在最前面**（先于 `transit-forwards` 与全部策略）直接指向该链路出站，所以策略不评判探测、
  也没有 webhook（不产生审计命中）。没有空闲端口、或 `link_url` 端口非法（0/超 65535）时，相应链路不编出探测入站，e2e 记 `probe_unavailable`，**不拒绝配置**。
  范围 31000-31999 在 Linux 默认临时端口段（32768-60999）之下，内核分配的客户端端口不会占用它。**残余风险**：
  分配器只避开编译已知的绑定，本机无关进程若监听此范围内同一端口，核心会拒绝该入站；可用
  `net.ipv4.ip_local_reserved_ports=31000-31999` 保留此范围。**探测入站无认证**：本机任何进程都能经它
  以出口身份访问 `link_url` 的主机:端口（单租户节点可接受）。调度：间隔在一轮结束**之后**才开始计时，一轮最多
  8 个并发、每个限 `timeout_ms`，全超时时约 ceil(N/8)×timeout，轮次不会叠加。e2e 只读响应头、不读也不排空响应体，直接关连接。
  没有 `Probe`（或 `link_url` 为空）时编出的配置逐字节不变（`testdata/golden-links-no-probe.json`，两种引擎各一份，
  由探测功能之前的版本生成）。
- **传输（`transport`）不经内核**：agent 直接 TCP 连到 `LinkOut` 的出口地址:端口。
- **转发（`forward`）**：`tcp` 连转发的目标；`quic` 发一个 1200 字节、未知版本的 QUIC 长包头，要求收到
  把连接 ID 对调回显的 Version Negotiation（沉默按 `timeout` 计失败，没有第三种答案）；`tls` 连**转发自己的绑定**
  （前置口，环回地址）发手写的 ClientHello，SNI 取 `Transit.Fronts` 顺序里第一条以该转发为目标的路由的第一个名字，
  收到 ServerHello（记录头 0x16 + 握手类型 2）算成功。
- **`internal/agent/prober.go`**：`Prober.Run` 按 `interval_seconds` 调度，每次尝试限 `timeout_ms`，同一轮最多 8 个
  并发；每个（key, kind）在内存里保留最近 20 次尝试（不持久化，重启清零）。结果给最小/中位/最大 RTT（毫秒，仅成功
  样本；偶数个取中间两个的平均）、窗口内最近一次失败的类别、最后一次成功的墙钟。对象（链路/转发/方法/链接 URL/
  环回端口）的摘要变化时窗口重置；与它无关的配置变化不重置。错误分类：`timeout` `refused` `tls`
  `http_status`（非 2xx/3xx）`dns` `probe_unavailable` `other`。核心没有运行当前部署（状态或摘要不符）时 e2e 不发
  请求，直接记 `probe_unavailable`；核心接受连接后又断开（链路不通）记 `other`。e2e 是对环回端口的 HTTP(S) GET
  （https 用 URL 主机做 SNI 并校验证书），计时到首字节。
- **计量**：探测流量是链路自己的传输流量，不是用户的。Xray 入口的出站统计本来就覆盖；sing-box 把探测入站
  映射成 transit 键 `lnk_<id>`（`decodeTelemetryMapping`），只记到该链路，不进任何用户或监听器，也没有在线 IP。
- 真实内核：`internal/core/linkmatrix/probe_test.go`（入口/出口 × 两种引擎 × 两种协议）用只有出口能到的
  `127.0.0.2` HTTP 服务，入口策略特意封掉该地址：e2e 成功；Xray 入口的审计接收端在探测期间零 POST（先用用户流量
  证明接收端有效）；sing-box 入口链路计数增加、用户与监听器为零；停掉出口后一个窗口内两项都失败。变异：探测入站在
  无 `Probe` 时也编出 → 两份 golden 失败；探测规则不排最前 → 编译单测与真实内核测试都失败。
- 注意：本仓库还没有编译 `Transit.Fronts`，`tls` 探测只依赖协议数据，真正的前置口出现后才有对象可测。

**托管中转·透传（2026-11-16，开发分支）**：配置流新增 `Transit.Forwards`（能力
`transit.forward.v1`，两种内核都声明）。节点把一个端口原样转发到落地服务器，不鉴权、不解密，
落地看到的来源是本节点。Xray 编译为 `dokodemo-door`，sing-box 编译为带 override 的 `direct`
入站；两者都在路由最前面加一条规则，把转发流量直接交给 `direct`，**目的地策略不评判转发连接**
（否则落地在私网地址时会被 private 规则拦下，真实内核测试与变异测试覆盖）。转发与监听器同端口、
或通配地址与具体地址同端口时，拒绝的是该转发对象本身。core 标签前缀是 `transit-`，不是 `psp-`，
后者在所有解析器里意味着“后面是监听器键”。
转发作为 config 流对象上报四态，不计入 Coverage；从配置中消失即删除状态。流量：Xray 从入站统计
读取，放在内存缓存里随全量报告上送（不持久化，重启最多丢一个周期，转发流量不计入任何用户）；
sing-box 的流量来源是按连接记账的账本（沿用现有表与 schema，不升版本）：转发连接没有用户，
按入站标签 `transit-fwd_<id>` 只记到该转发的汇总行（客户端为空、不进在线 IP），不计入任何用户或监听器。
新内核进程启动时结转用户与监听器汇总，转发/链路汇总归零（它们的计数纪元随进程变化，面板按新纪元整额入账，
结转会重复计数）。
依赖 Protocol `v0.6.0`。

```
protocol/     线上契约，本地实现已定稿
  keys.go       ClientKey / SubjectKey —— 两个不能互换的类型
  version.go    Version{Epoch, Version} —— 成对，不是裸 int64
  segments.go   Segment[T] + 三段的 body
  report.go     NodeReport —— 节点的上行
  envelope.go   SyncResponse + Envelope + ShouldSendFull
  validate.go   不可信报告的唯一边界校验
  protocol_test.go
internal/agent/       HTTP 拨出、三段接收、可重入应用、报告与调度
internal/state/       持久化端口
internal/state/sqlite SQLite schema v9：流、对象、计数、配额闸、幂等 outbox、deadline-aware task execution journal、core 部署与 sing-box 事件账本
cmd/contract-agent/   C2 真 agent 契约执行器（仅 core 为确定性替身）
cmd/node/             生产 daemon：同步、安装、编译、运行、观测、离线执法、优雅退出
internal/core/        Compiler / Supervisor / Telemetry + Xray / sing-box 实现
corecatalog/          精确、校验和固定、跨平台的 Xray / sing-box 版本目录
deployment/           私有凭据 + exact Node release 的 Linux/systemd 安装脚本渲染器
.github/workflows/    test/race/vet、六平台编译、Release + GHCR 多架构镜像
```

**Xray 与 sing-box 生产路径均已接通。** 一轮同步把本地观测、期望文档接收和至多一次 core 收敛串成一个提交边界；
精确 core 安装、配置校验、原子替换、失败回滚、重启前 digest 核验、Xray 计数读取与断网时到期/配额
停用都在生产 composition root 中。五类长期服务由统一 supervisor 管理，任何一项异常都会取消并排空
其余服务，goroutine panic 不会悄悄留下半活进程。

sing-box 固定核验 `1.14.0`，原生编译 VLESS、VMess、Trojan 和 Shadowsocks-2022。其官方 API
仅绑定回环地址并使用本机持久随机 Bearer secret；长期 gRPC 连接事件先进入 SQLite 幂等账本，再汇成
用户/监听累计计数。重连 reset 以绝对计数去重，core 重启结转已落盘累计值。reset 中缺失先前已知的
活跃连接会明确报 `core_telemetry_gap`；但 sing-box 上游只保留最近 1000 条关闭连接，且 reset 没有单调
cursor/完整性标记，
因此断线期间“完全新建又关闭、且已被历史淘汰”的连接目前无法被证明或归户。不得声称任意长断线下精确计量。
`TestRealityHandshakeMatrix` 用本地 TLS 伪装端与 HTTP 目标实际跑通 Xray 26.6.27、Mihomo 1.19.30、
sing-box 1.14.0 三客户端，目录中的 handshake evidence 对应这条可重复测试。

HTTP/SQLite/apply/report 已由
PSP 的 `TestLive_RealNodeAgentContract` 启动真实进程跑过两轮合流验收。跨仓发布顺序固定为：
先发布本仓库，再更新 PSP 的 pseudo-version；发布前 PSP 只可通过父目录 `go.work` 联调。

## 2. 一分钟看懂协议

节点**主动连**面板，一个端点、一次往返、双向：

```
        POST /v1/node/sync
节点 ──────────────────────────▶ PSP
     上行 NodeReport（我持有哪些版本、收敛到哪一步、计数器）
     下行 SyncResponse（三段带版本的内容 + 信封）
```

三个流，各自独立编版本，装在同一个响应里：

| 流 | 装什么 | 为什么单独一段 |
|---|---|---|
| `config` | 监听器 | **reload 隔离**——停用一个用户不该让监听器配置的 ETag 失效 |
| `roster` | 客户端名册 | 变动最频繁的那一份 |
| `directives` | 配额、影子并发预算 | 由 PSP 聚合全车队后算出，与前两者节奏不同 |

**两个周期，都由 PSP 在响应里下发，节点不存策略：**

| | 字段 | 默认 | 决定什么 |
|---|---|---|---|
| 轮询周期 | `next_poll_seconds` | **30 秒** | 配置多快到达节点 |
| 全量上报周期 | `full_report_seconds` | **60 秒** | 车队计数拼图能有多陈旧 |

轻量轮询带 `partial: true`,省掉 `objects` / `listener_counters` / `clients` / `subjects`。
判定用 `protocol.ShouldSendFull`,**不要自己写一遍**。

## 3. 下一步做什么

### 按目的地分流（`transit.route.v1`，protocol v0.9.0）

Agent 总是声明 `transit.route.v1`（`staticCapabilities`，两个引擎都编译）。`Transit.Routes`
让一个 listener 按目的地走不同出口；`DestinationRule.Exits` 把策略规则限定在某些出口上。
出口 = 第一条命中的 route rule，否则 listener 的默认出口（egress 链路，否则 `local`）。
**没有 routes 的 listener 逐字节与以前相同**（golden 不变）。

每个有 routes 的 listener，在 transit 规则之后，按协议的编译契约依次输出：

1. 对每条 route rule k（按顺序）：**段 k** = 所有 `exits` 为空或含出口 k 的策略规则，保持策略
   顺序和各自动作，与 route k 取交集；然后是 route k 的 **catch-all** → 出口 k；
2. **默认段**：`exits` 允许默认出口的规则，即今天的 egress 拆分输出，末尾是链路 catch-all。

靠前的段的 catch-all 吃掉本 route 的流量，"先匹配先赢"才成立，**不要把顺序改了**。允许类
（allow、exempt、usage catch-all）走本段出口；observe 走 dialerProxy=该链路的 freedom
（`local` 用原来的）；block 保留黑洞，开了 `audit_egress` 时按链路拆（`psp-deny-<id>~lnk_N`）。
route 的出口链路不在本次编译里 → 拒绝**该 listener**（config 对象错误，`PlanTransit` 里统一做，
两个引擎共用），绝不退回 `local`。

实现位置：`core/transit.go`（`TransitPlan.Routes/RouteGroups/Unrouted/DefaultExit`、
`SegmentSuffix`、`ListenerError`）、`core/policy.go`（`PolicyPlan.ForBase/ForSegment`、`ExitsAllow`）、
`xray/route.go`、`singbox/route.go`。

- **sing-box**：用 `logical`/`and` 精确表达交集，没有近似。route 的目的地只写一次，是 inline
  `rule_set`（`route.rule_set`，tag `psp-route-<组>-<id>`），各段引用它，体积随 route 数加规则数
  线性增长，不是乘积。`on_demand` 下 routed listener 有自己的、只作用于其 inbound 的 `resolve`，放在
  它们第一条读地址的规则之前；unrouted listener 的 resolve 与没有 routes 时完全一样
  （`finishRoutes`）。routed 的规则先放在 `config.routed`，等对 unrouted listener 做完
  `applyEgress` 之后再拼回去。
- **sing-box 的 sniff（重要）**：sing-box 拨号用客户端请求的目的地，不能拨嗅探到的名字（Xray 可以），
  所以需要 sniff 的策略下，route / 策略 / 拨号三者不能读不同的名字，否则客户端写个 Host 就能选出口、
  绕过按出口限定的 block。routed listener 按"客户端请求的是什么"分开：**请求域名**的连接在 sniff
  **之前**用请求的名字完整决定（各段 + 以 `domain_regex "."` 限定的 catch-all），到不了 sniff，Host/SNI
  改变不了出口也改变不了哪条按出口限定的规则生效；策略里有 protocol 规则时，在各段之前对 routed inbound 上
  请求域名的连接先做一次只嗅 BitTorrent 的 `sniff`（`"sniffer":["bittorrent"]`，只设 protocol 不设域名），
  所以 protocol 规则仍然生效（TCP 实测；UDP/uTP 未测，harness 的 SOCKS 客户端只有 TCP）；
  **请求地址**的连接照常过 sniff（策略读它声称的名字，策略本来就有的限制），但 route 绝不按声称的名字
  选它：sniff 之后的 route 只剩地址/端口/网络部分（`…-ip` rule_set），没有地址的 route 直接略去。
  Xray 拨的是嗅探到的名字，所以声称的名字就是生效的名字。实测见 `linkmatrix/route_test.go`
  `checkSniffed`（两个引擎各自的预期不同但都自洽）。
- **Xray**：用 `protocol.IntersectDestinations` 逐对求交。`exact=false` 时结果是超集：block 照用
  （只会多拦）；allow/observe 副本**丢弃**（fail closed，流量落到后面的规则），并通过
  `Artifact.Issues` 报 `route_policy_approximate`（`runtime.recordArtifactIssues` →
  `agent.IssueSink`，key=listener，detail=`<规则> on <route>`；按 artifact digest 去重）。
  route 自己的 ports/network 求交总是精确的。`on_demand` 下只写域名的规则对写了地址的 route 其实是
  精确的：一条同时带 `domain` 与 `ip` 的 Xray 规则（两者 AND）就是"域名命中且解析进 route 的 CIDR"
  （`hostnameThroughAddresses`），不再丢弃、不报 issue。**trailing-dot 守卫手工求交**
  （`dotGuard`）：直接用 `IntersectDestinations` 会得到"整条 route 都拦"；带点主机名永远
  不匹配 `domain:`/`full:`，只会命中包含的 `keyword:`，`on_demand` 下再加"域名正则 AND ip"
  的单条 Xray 规则（Xray 同条规则的 domain 与 ip 是 AND）。
- **tag**：段副本的规则 tag 后缀 `~<出口>~r<k>`（`~lnk_8~r1`、`~local~r2`，默认段 `~<出口>~r0`），
  在规则 id 与 `a`/`b` 半之后；Xray 不允许重复 ruleTag。路由完全相同的 listener 合成一组共用
  规则，第二组起加 `~g<n>`。`~r` 只出现在 ruleTag 上；outbound 名保持审计接收端读的形式
  （`audit_egress` 下链路段 `psp-deny-<id>~lnk_N`，`local` 用原名 = 没有 egress），接收端不解析 `~r`。
  `linkmatrix` 里的真核审计测试覆盖 compiler→core→接收端：X P2 → (p1, lnk_8)、Y P3 → (p2, "")。
- **预算**：一个 routed 编译每组最多 20,000 条核心规则、配置最多 32 MiB、目的地条目（域名+CIDR，跨组
  累加）约 1,000,000（`core.MaxRoutedRules`、`MaxRoutedConfigBytes`、`MaxRoutedEntries`）。**权威的是增量守卫
  `core.RouteBudget`**：两个引擎在生成 route/段规则时每追加一条规则就计数（规则里**每个列表的每个元素**：
  `core.CountEntries` 通用遍历，不按字段名，所以以后加字段也不会漏；含 source 网段、用户、exempt 用户、
  inbound tag、嵌套规则；另加规则数），
  一旦超限立刻中止构建，拒绝该组第一个 listener（config 对象错误，消息带组号和已达条目数）；做会一次性分配
  大块的步骤（Xray 的求交）之前先 `Check`。`EstimateRoutedEntries` 只是构建前的快速路径，**可能低估**
  （看不到 exempt/usage/trailing-dot、route matcher 的副本、hostname-through-address 规则），不可作为依据。
  回归测试：`internal/core/routebudget`（各种会爆的形状，断言峰值堆 < 256 MiB、拒绝为 config 对象错误）。
  sing-box 上策略规则的 matcher（域名/CIDR/source 网段；`auth_user` 规则集不支持，留在规则上并计数）达 16 条以上就写成一个 inline rule_set 全局只写一次（`psp-rule-<id>`），
  各段引用；Xray 没有共享 matcher，按每段副本×route 条目的上界估算并提前拒绝。实测（一条 50,000 域名
  的 block × 64 条纯端口 route）：sing-box 1 组 2.65 MB / 峰值堆 12 MiB / 0.16 s，3 组 2.86 MB / 14 MiB /
  0.44 s；Xray 估算约 325 万条，直接拒绝（10 ms）。
- **测试 harness**：`policylive.FreePort` 改为进程内分配器：端口取自 21000–29999（20000–20999 留给开发机上反代的服务；都在内核临时端口范围之下），
  分成 9 个 1000 的块，每个测试二进制按可执行文件名哈希取一块；发放前 TCP 与 UDP 都确认空闲，同一进程
  不重复发放、不回绕，用完即 `t.Fatal`。没有做"core 报 address already in use 就重试
  Start"（端口写进了配置里，重试要重新编译）。
- **作用域**：有 routed listener 时，其余规则都显式列出 inbound（unrouted 的），不会在 routed
  listener 的段之前误判它的流量；带 `exits` 的规则对 unrouted listener 也按其默认出口生效。
- **已知限制**：Xray 的 sniffing 检查按整份策略做，可能要求一个其规则全在够不着的段里的
  listener 开 sniffing（偏严，不放过）；域名 route 在 Xray 靠 sniffing/请求域名匹配。
- **测试**：`xray/route_test.go`、`singbox/route_test.go`（顺序、Exits、local、近似丢弃+issue、
  缺链路、tag 唯一、分组、on_demand）；`core/transit_route_test.go`；`auditsink` 的 `~r` 后缀；
  真核矩阵 `linkmatrix/route_test.go`（`TestRouteMatrix`，entry/exit 引擎两两组合：
  目标服务回报来源地址，exit 以 127.0.0.2/3/4 区分；含 X 同时命中 r1/r2 的消费顺序、
  `Exits` 只管对应出口、停掉出口 C 后不泄漏到本地）。跑法：设 `PSP_TEST_XRAY_26627_BIN`（或 `PSP_TEST_XRAY_BIN`）和 `PSP_TEST_SING_BOX_BIN`，`go test ./internal/core/linkmatrix -run TestRouteMatrix`。

### SNI 前置（`transit.sni.v1`，protocol v0.9.0，只有 Xray）

`Transit.Fronts` 让几个 TLS / REALITY 用途共用一个 TCP 端口（通常 443）：agent 自己占着端口，按
ClientHello 的 SNI 把原始连接分给目标，**不解密**。能力 `transit.sni.v1` 在 `staticCapabilities`
里**不声明**（协议规定不能前置的引擎不得声明）：`engineCapabilities` 每份报告都问一次
`Runtime.Engine()`（期望配置选的引擎，最近一次收敛时记录），是 xray 才带上，所以切到 sing-box 后
下一份报告就撤回；第一次收敛之前引擎未知，也不声明。面板必须只向声明了的节点发 Fronts；万一
发到 sing-box，**sing-box 编译器只拒绝 front 和它前置的一切**（listener、forward、link、
client 的挂接都从编译里去掉，`core.WithoutFronts`），这些对象各是一个 config 对象错误
（`SNI fronts require Xray`，`Artifact.Rejected`，`ObjectError.Related`），**其余配置照常编译
部署**；绝不会出现「被前置的 listener 自己绑在公网端口上」。`Artifact.Rejected` 是新的窄通道：编译
不失败，但列出的对象在 `round.objectResult` 里被判 rejected，其它对象不受影响。

**规划在 `core.PlanTransitFronted`**（Xray 用；`PlanTransit` 不带支持，遇到 Fronts 就拒绝）：

- front 占 `Listen:Port`；每个 `FrontedListener` 的 inbound 改绑 `127.0.0.1:LoopbackPort`，
  listener 自己的配置里仍是公网端口（订阅仍写 443）。编译器在 listener 循环里就把被前置的
  listener **排除出公网 bind**（它们本来就共用同一个端口），规划后再 `moveFrontedListeners`。
- 被前置的 listener 必须：已启用、TCP（`raw`/`tcp`）、TLS 或 REALITY、公网端口 = `Front.Port`；
  否则**只拒绝这个 front 及其前置的所有对象**（一个 `ObjectError`，`Key`=front，`Related`=其余）：`xray.Compiler.Compile` 捕获
  这种 front 错误，用 `core.WithoutFront` 把该 front 从快照里去掉再编译一次，拒绝记进 `Artifact.Rejected`，其它 front 和
  其余配置照常部署（别的错误仍然整体失败）。
- loopback 端口与其它所有 bind 比（含通配、含 core 自己的 API 地址），冲突同样拒绝 front。
  探测端口段 31000–31999 也算：先占 front 的 loopback，探测再分配，所以探测会绕开它们。
- External 默认若是本机某个网卡地址、端口等于 front 端口、且 front 监听全部地址（或正是该地址），拒绝
  front（会回环；IPv4-mapped 先规整）。`FrontSupport.Local` 可注入地址列表（测试用）。NAT 后的公网 IP
  不在网卡上，这里看不到，必须由面板（知道服务器被观察到的地址）检查。
- 被前置的 listener 自己开了 `sockopt.acceptProxyProtocol`（或 raw/tcpSettings 里的）→ 拒绝 front：front 会自己
  加一层 PROXY 头，listener 会期待两层。
- 被前置的 forward 没有自己的 socket（`TransitPlan.FrontedForwards`，不在 `Forwards` 里）；
  被前置的 link 仍是 inbound，但改绑 loopback。**协议没有给 link 的 loopback 端口**，所以由 agent 从
  探测段按 link key 哈希起点分配（`TransitPlan.LinkLoopback`，同一个 key 通常拿同一个端口）。
  **分配发生在所有其它 bind（未被前置的 forward/link）都占好之后**（`planFrontLinks`），否则会撞上它们。

**Xray 输出**（`xray/front.go`）：

- front = `dokodemo-door`，tag `transit-fnt_N`，`settings.address/port` = Default 的目的地，
  `sniffing {enabled, destOverride:["tls"], routeOnly:true}`。
- 路由规则放在**所有规则最前面**（探针规则之后、`transit-forwards` 之前）：每条 route 一条
  `inboundTag=front + domain:full:<名>` → 该目标的 freedom；末尾一条 catch-all → Default。
  front 的连接不受目的地策略评判（评判的是它变成的那条用户连接，进到 loopback 的 listener 之后）。
- 各目标的 freedom 都用 `redirect` **显式写目的地**，嗅探到的名字永远不是拨号对象：
  - listener / link：`redirect=127.0.0.1:<loopback>`，`proxyProtocol: 2`，`finalRules` 只允许
    127.0.0.1（Xray 默认拒绝代理流量去 loopback）；对方 inbound 带 `sockopt.acceptProxyProtocol:true`，
    所以 listener 看到的是**客户端自己的地址**（在线 IP、源 CIDR 规则都对）。
  - forward：`redirect=<forward 的 target:port>`，**tag 就是 `transit-fwd_N`**，原样中继，不带 PROXY 头。
  - External（只能是 Default）：`redirect=host:port`，没有 `finalRules`——它是别处的站点，解析到
    loopback 会被 Xray 拒绝，这是想要的。
- 出站统计只在「有被前置的 forward」或「有 LinksOut」时打开（系统策略是 artifact 的一部分，其它节点
  digest 不变）。

**遥测**：front 不是用户，也不是 forward。`decodeXrayPresence` 跳过 `transit-fnt_*`；被前置的 forward 没有
inbound，在场判断看 `transit-fwd_N` **outbound**，计数读 `outbound>>>transit-fwd_N`（和 inbound 计数
相加，因为只会有一个存在）。用户只在 listener 的 inbound 上记一次。front 作为 config 对象走四态收敛
（`transitObjects`、`sqlite.validateObject` 都认 `fnt_`）。

**探测**：`ProbeMethodTLS` 对被前置的 forward，prober 拨 forward 的 bind（= front 的）并发 route 的
第一个 server name；`frontmatrix` 里用真 front 验证过，landing 停掉后探测失败。

**限制（写进 README）**：只有 Xray；客户端不能把 ClientHello 拆进几条 TLS record（front 只读第一条）；
纯 HTTP 探测要等嗅探放弃，约 1 秒才交给 Default。

**测试**：`internal/core/frontmatrix`（真 Xray，各版本；PoC `frontpoc` 已删）覆盖：两个 listener 共用一个端口、
raw 中继逐字节一致（两侧各一个 tee）、未知/无 SNI 到外部站（SNI 是解析不了的名字）、PROXY 源地址
（在线 IP + 源 CIDR 封锁）、计数（用户只记一次、front 不是用户、forward 计数 = 中继字节）、link、
策略不评判 front、TLS 探测、sing-box 拒绝。无 front 时逐字节相同由 golden（`golden-fronts-off.json`，
由 front 之前的版本生成）加一次跨 768 个配置、三种编译器的差分保证。

**不要**：把 front 的规则放到策略规则之后；给外部默认加 `finalRules`；让被前置的 listener 重新出现在公网 bind；
让 sing-box 编译器「忽略」Fronts。

**被丢弃对象的状态对账**（`Processor.reconcileRejections`）：一个没变、已 applied 的对象不会被问到 runtime，
但新的部署可能把它丢了（front 被拒时它前置的 listener、切到 sing-box、重复凭据）。所以每轮 `Finalize` 成功后，
对 `RejectionSource.Rejections()`（当前**已确认**部署的 `Artifact.Rejected`，和 idle 记录一起设置，部署失败不改）里的每个
已知对象，把状态改成 rejected。反过来，rejected 对象在 config 或 roster **任何**一个变了的时候都重新问一次
（`reopen`：状态机不允许同版本 rejected→applied，所以先放回 pending）：拒绝它的原因可能在别处。重启后
`RestoreStatus` 从已确认的部署恢复所选引擎，第一份报告就能带上 `transit.sni.v1`。

### 同一 listener 上的重复凭据

同一 listener 上两个启用的 roster 行凭据相同，core 只当成一个用户，流量和限额会记到先到的那行。编译器
（Xray 和 sing-box，`core.CredentialSet`）在 listener 的用户循环里：**先**校验凭据（空 UUID 报
"UUID is required"，不算重复），再与前面的比；**后一行**（按 client key 排序）被从该 listener 去掉，作为
**该 client 的** roster 对象错误（`Artifact.Rejected`，`DuplicateCredentialRejection`，写明重复了谁）上报，
前一行照常服务，**其余配置照常编译部署**（只有重复的 email 仍是整体失败）。比较规则就是引擎自己的：
Xray 的 VLESS UUID 第 6、7 字节置零再比（Xray 就是这样给用户建索引的）；sing-box 的 VLESS 和两边的 VMess 比
完整 UUID；Trojan / Shadowsocks 比密码。不同 listener 上的相同凭据是不同用户。目前没有编译器支持
Hysteria 2，所以不写它。

### 压缩 sync（`sync.gzip.v1`，protocol v0.9.0）

Agent 总是声明 `sync.gzip.v1`（`staticCapabilities`），`HTTPSyncer`（`internal/agent/transport.go`）
实现整套协商，状态机用 `protocol.SyncCompression`，不要自己再写一遍：

- 首个请求一定是明文；PSP 在 2xx 响应上带 `Accept-Encoding: gzip` 后才压缩后续请求。
  只有 2xx 会改变状态，5xx 与网络错误不动状态；对压缩请求收到 400/415 时在同一轮内用
  明文原样重发一次，并在 1 小时内不再压缩（冷却期内的广告包括重发那次的都忽略）。
- 请求带 `Accept-Encoding: gzip` 才允许 PSP 压缩响应；响应是 gzip 而我们没要过则拒绝。
- `Transport.DisableCompression = true`（克隆调用方的 transport，不改原对象），否则 Go
  会无上限自动解压，绕过两个限制（以前遇到会 gzip 的代理，Go 先无上限解压再交给我们；现在
  线上上限卡在压缩后的字节，解压后另有 64 MiB 上限）。响应一律走 `SyncEncodingFromHeaders` +
  `DecodeSyncBody`（线上 16 MiB、解压后 64 MiB）；`HTTPOptions.MaxResponseBytes` 只限制线上
  字节，超过 16 MiB 的值在构造时截到 16 MiB。非 2xx 的错误体若被代理 gzip，同样有界地解开
  （输出上限 4 KiB 摘要）。`ObserveResponse` 只在响应体完整读取并解码成功后调用：截断或
  非法的 2xx 不会改变压缩状态。
- 统计口径：`last_request_bytes` / `last_response_bytes` 是线上字节（可能是压缩后的）；
  被 400/415 打回而明文重发的一轮，记录的是那次明文重发。
- 压缩状态有互斥锁保护，但约定只有一个 sync 循环。报告构建器的体积检查不变（明文
  JSON ≤ 16 MiB），对端不声明时行为与之前逐字节一致。
- 测试：`transport_gzip_test.go`（老 PSP、广告后压缩、gzip 响应、超限解压、415 重发与冷却、
  5xx/网络错误、未请求的 gzip 响应、DisableCompression）。

### 安装/重装对接（2026-09-12）

`deployment.RenderLinux` 是 PSP 调用的唯一 Linux/systemd 脚本模板。默认二进制安装在
`/opt/passwall-node`，保留 identity/config/data；精确版本、身份、endpoint 或凭据不一致的
已有安装停止等待人工处理，不自动升级/换绑。Docker Compose 改为显式 `NODE_VERSION`
镜像，手动安装仍可使用六平台发行档。模板本身不含真实凭据，渲染结果含长期秘密，须私下
传输、0600 保存并删除；它不是公开 bootstrap URL。

重装机器可沿用原 AgentID + 凭据重新取三流，不必重建 PSP server/node/client 行；须停旧实例。
若公网代理地址改变仍须更新节点地址。清空本地数据库时 counter epoch 使用新的随机正数
命名空间；已有数据库里每个 client/listener 行的 epoch 原样保留。core 重启只推进本地的
进程 epoch：上报的计数器跨 core 进程累计，上报 epoch 在该行首次采样时确定后不再变化
（中转计数器除外，仍按进程 epoch 上报）。PSP 只在 epoch 变化（重装、行被重建）时重新 seed
raw baseline，历史 lifetime/period usage 不清零。这只是普通重装的计量衔接，不是 DB/VM
快照恢复检测。单机真实 Linux/systemd 启动仍需部署验收，脚本返回成功不等于代理已就绪。

首个可下载版本 `v0.0.1-beta1` 已发布，但 Go 1.25.0 / Alpine 3.20 已结束支持，发行说明
明确限制为隔离测试，暂勿用于生产；不可重绑 tag 或替换资产。本轮 `v0.0.1-beta2` 先更新
首选构建工具链 `go1.26.8`（最低要求 `go 1.26.0`）和两条 Docker 的 Alpine `3.24.1`
基线。六平台产物均检查实际编译器、OS/arch、CGO=0、VCS revision 与 clean 状态；发布
只接受安装器相同的严格 tag 规则，tag 的 commit 必须匹配当前执行 ref，不可覆盖已有
发行版。跨仓仍先发布 Node，再更新 PSP 已发布 module pin；本地 `go.work` 不是验收证据。

### B1 — `protocol/conformance` 一致性测试

**状态：已完成。** 引用完整性、对象四态与配额残差都有变异体/反例测试。

类型已经守住了六条决定（见 [README](README.md) 的表）。剩下三条**类型守不住，只能靠测试**：

1. **引用完整性的三态裁定**
   - `roster_ahead_of_config` = **自愈中的正常态，不告警**,超过 K 轮才升 Issue
   - 版本闭合但 key 找不到 = `attachment_unknown_listener`,PSP 侧缺陷
   - 监听器被拒 → 该挂载记 `blocked`,**该 client 不得判 applied**
2. **闸态迁移**:`applied` / `pending` / `rejected` / `blocked` 之间哪些迁移合法，
   以及 `pending` 与 `rejected` 两个可超时态的超时行为
3. **残差算术**:滞后的聚合值**不许被表述成「满足了上限」**

**完成判据**:每组都要能被一个**故意写错的实现**打红。写完之后对每条至少构造一个变异体，
确认它真被抓住——本项目反复出现的失效模式是「测了函数，没测调用点」。

### B2 — agent 骨架

**状态：已完成。** 真实 HTTP client、SQLite schema v9、三段独立接收、可重入 join、
config add/update → roster → config delete 顺序、epoch 恢复、全量/轻量报告、配额周期推进、
对象超时升级与幂等 outbox 均已落地。Issue outbox 成功投递后保留 dedupe tombstone：持续存在的
同一问题不会在每轮重新触发即时上报、把未来生产同步循环拖进无间隔自旋；task result 则以 journal
作为唯一长期副本，ACK 后删除 outbox payload，需要时可重新武装。

`POST /v1/node/sync` 的客户端侧、三段的应用、状态上报。**先不碰 core。**

必须照做的几条（写错了很难在后期发现）：

- **应用顺序**:config 新增与修改 → roster 全量 → config 删除
- **join 必须可重入**。**禁止 `requires_config_version >= N` 这类门**——
  可重入的 join 严格强于一个有序投递保证
- **交集为空仍物化 client,绝不删除**（删除会让累计计数从 0 重来）
- **epoch 变高就清零本地已提交版本**。没有这条，一次 DB 还原会让 agent 永久拒收、
  无限期以旧配置服务，唯一出路是重装——**而 DB 还原是常规运维事件**
- **心跳数字没变也发**
- **`objects[]` 对 clients 是含零值的全量枚举**（`partial=false` 时）
- **产生 Issue 时不等周期，立即发一次报告**（用 `partial` 报告）。
  上行事件驱动、下行定时轮询——因为「有东西要取」只有 PSP 知道
- config / roster 的覆盖度必须与本地全量物化集合精确相等；directives 的覆盖度是 PSP
  声明的**全车队分母**，只要求不小于本机收到的条目，不能误判为本机数组长度
- **相同配额文档重放必须是内容幂等**。本地跨过周期边界后不能被旧文档复活上一期授权；
  每次同步（包括 partial）在生成报告前先推进到期授权
- **`Applied` 只能是字节真收到并落盘的版本**,绝不是从 `unchanged` 响应上读来的
- `(epoch, version)` 必须两项都为正；半零坐标在接收、状态机、SQLite 三层都拒绝
- 已 applied 且内容和 listener 依赖都未变的 client 不触碰 runtime；pending / blocked 仍重试
- task 只按同一轮 `NodeReport.capabilities` 双门槛下发：必须同时有 `task.execution.v1` 与
  `task.<kind>`；带截止时间的真实任务还必须有 `task.expiry.v1`。旧 agent 和只具备 durable
  基础设施、没有该 kind handler 的 agent 都 fail closed
- task ID 只允许小写 canonical ASCII（避免 MySQL 默认 collation 与 SQLite/Postgres 对大小写作出不同裁定），
  并与 `SHA-256(domain NUL || kind NUL || exact args bytes)` 绑定；同 ID 同内容重放不再执行，
  同 ID 异内容整批回滚并持久上报 `task_identity_conflict`
- `not_after_ms` 是不可更改的最迟开始时间，不是完成 TTL，单独参与任务/结果身份比较，不能
  更改 v1 输入 digest。零值只兼容旧基础设施记录；真实 producer 必须设置正值
- claim 先把 `received → running` 落盘再调用 handler；`running → terminal` 与 result outbox 同事务，
  success / failed / indeterminate 是互斥的三个 wire 状态，终态不可修改
- result 在报告成功前至少一次重放；ACK 后删除 outbox 中的重复 payload、journal 保留终态，PSP 再下发
  同一 task 时从 journal 重新武装结果，不会重做副作用
- 同步单向载荷上限统一由协议包固定为 16 MiB；Issue 字段在进入 outbox 前 UTF-8 安全截断，
  live IP 在持久化前解析、去重并规范化，避免一个坏观测永久毒化后续报告
- 响应调度字段在 outbox 确认前整体校验（心跳至多 1 小时、全量周期至多 1 天）；
  分段缺陷仍按协议只拒收该段，不能把独立流退化成全有或全无
- 删除集每轮都由“当前文档 vs 本地持久化 runtime 行”重算，不能只依赖首次变更的 old/new diff；
  runtime 删除失败会跨后续 `unchanged` 心跳重试，成功后 runtime 与对象状态同事务清理

### B3 — core 配置生成 + 进程管理

**明确排最后。** 前面的价值全部依赖对着真 PSP 的契约测试能跑起来；
先写 core 会得到一堆没有验收标准的代码。

**状态：Xray 与 sing-box 路径已完成（2026-09-11）。** 发布矩阵与 PSP 一致（六平台二进制 + Linux
amd64/arm64 Docker）、core
采用 `Compiler / Supervisor / Telemetry` 三端口且先实现 Xray、TLS 证书由 PSP 管理并由 agent
原子安装。`corecatalog/` 是 Node 安装/编译与 PSP 选择器共用的唯一目录：只接受精确列出的版本，
不接受 `latest`，每个平台资产固定官方 SHA-256，受限版本必须显式确认。Xray 默认固定
`26.6.27`；`26.7.28` 自动写 `minClientVer=0.0.0`，三客户端握手已核验；`26.9.9` 只允许
Xray 与 `chrome + support-x25519mlkem768` 的 Mihomo，sing-box 的失败也已作为预期失败写进证据。
`26.11.9`（2026-11-17 审核）与 `26.9.9` 同属受限：Linux/amd64 上 Xray 客户端与开启 ML-KEM 的
Mihomo 通过，不开 ML-KEM 的 Mihomo 与 sing-box 1.14.0／1.14.4 客户端均落到伪装证书；它带有上游
26.10.21（CA）与 26.10.31（默认关闭 MPTCP）的安全修复，而推荐的 `26.6.27` 没有。sing-box `1.14.4`
为 verified（非推荐）：编译、策略、守护进程 API、链路矩阵与三客户端握手在 Linux/amd64 通过，
musl 构建在 Alpine 镜像内以非特权只读方式安装执行通过；CI 夹具仍只固定推荐的 1.14.0。
完整 REALITY 兼容门见 PSP ADR 0029。PSP 已接通严格 Bearer `/v1/node/sync` 生产路由；创建
原生节点时铸造 agent ID + 长期随机凭据，认证仍读 SHA-256；PSP 另存加密副本，管理员可重复取回
同一安装脚本，轮换仍是显式操作并立即吊销旧值。`Client.ExpiresAtMS` 已由 PSP 的单一有效到期链铸造，runtime 在 PSP 断线时仍按
绝对截止时间本地停用。断线后才发生的人工/策略撤销若要更短窗口，仍需租约或第二通道。

sing-box `1.14.0` 的六平台官方资产同样固定 SHA-256，安装器支持安全的嵌套 tar.gz/ZIP 解包；切换
engine/version/binary/命令参数是一个原子部署身份，启动失败会整体回滚。当前 sing-box 编译范围刻意
限制为 VLESS、VMess、Trojan、Shadowsocks-2022；没有证据的协议不进入“推荐”承诺。
遥测重连能对已知活跃连接去重和查缺，但上述 1000 条历史边界是未解决的运营风险；在上游提供单调 cursor，
或我们加入可独立核对的全局累计边界前，长时间 telemetry 中断后的计数必须视为有条件，不能视为数学上完整。

durable task foundation 已完成。新增 `agent.upgrade.v1` 由受管 Linux 安装（systemd 或 Docker）按进程身份
注册，但只在 root-owned 升级助手 / Docker updater 就绪时通告；就绪状态每次同步上报都重新检查，变化写入日志，
不再只在启动时判断一次。`RealityProbe` 仍未实现。输入只允许精确目标/预期旧版本，必须有截止时间，禁止降级、
任意 URL/命令与浮动 latest。非 root daemon 经原任务通道接收；独立 helper 校验官方发行档、同 schema/
upgrade contract 后保留旧程序并切换，失败回退。发行 `SHA256SUMS.txt` 另有 Ed25519 分离签名，helper
使用内置公钥在下载/解包/执行归档前验证；同源替换归档与 checksum 不再能通过。签名私钥只进入
`release-signing` GitHub Environment（只接受 v*、release/* 标签）。自 2026-09-30 起按所有者决定，
预发布版不再需要人工批准，由「提交在 main 且其 Test 运行成功」的 gate 把关；转正式版（promote.yml）
改在有审批人的 `release-promotion` 环境里，且不接触签名私钥。旧 agent
不能追溯验证第一个签名版本，须经人工核验的维护路径完成这次过渡。新进程须重新认证同步、
严格 core 收敛，并给出新 activation
nonce/PID；helper 核实际非 root MainPID/运行映像 digest 后提交不可变终态，Recover 不重新执行。
helper 下载前拒绝 systemd drop-in 覆写并核验旧进程；备份 fsync 完成后、停机前重验同 boot 截止。
旧 beta2 需首个支持版本发布后人工维护一次，保留 config/data 并启用助手。Docker 不开放容器特权升级。
这不新增数据库/VM 快照恢复、通用终态 GC 或无损流量停机保证；详见 README 的 Remote agent upgrades。
core 选择仍是 declarative `ConfigBody.Core`，TLS material 仍随配置内联，不能重新伪装成 task。

**Docker updater 跟随 Agent（2026-09-30）**：远程升级 Agent
成功后，updater 以 Agent 正在运行的镜像克隆自身（临时名 `<N>-next-<8hex>`），候补不写任何 Agent 可见路径、
先自证（同镜像与版本、二进制 digest 等于就绪证明、能接受该 Agent、能读请求槽），再经 root-only
`upgrades/updater/handover.v1.json` 提交并交出 `updater/lock` 的 flock；新 updater 停止并删除旧的、改回原名。
不拉取镜像、不改动 Agent，也不改协议、能力、任务或 PSP（所有者决定：属于 PN 内部的助手维护）。只跟随
updater 自己成功升级装上的、更高版本、本机架构、带 `io.kazuhahub.passwall-node.updater-handover` 标签的镜像；
`PSP_NODE_UPDATER_FOLLOW_AGENT=false` 可关闭。4.0.1.6 及更早的 updater 没有这段代码，须手动重建一次。
信任基础不变（官方仓库、精确标签与标签、已作为 Agent 证明、只升不降、二进制 digest 绑定）；签名 digest
校验是后续项。真实 Docker 验证在独立的 `docker-updater.yml`（A1–A9 探针、E1–E10 端到端），不在 test.yml、
不自动阻塞发布：含此改动的版本须等它在发布提交上两架构全绿后再打 tag。详见 README「The updater follows
the Agent」与 `internal/upgrade/ACCEPTANCE.md`。

**升级拒绝原因可见（2026-10-01）**：起因是所有者的 NAS 节点（Docker，仅 UI）远程升级失败，updater
只记一句“labels do not bind…”，PSP 只显示 failed。现在 updater 的每条拒绝保留原句作前缀（日志检索依赖），
其后列出同类中所有失败的检查及实际值与期望值（标签、安全配置、镜像引用、仅
`PSP_NODE_AGENT_ID`/`PSP_NODE_DOCKER_REMOTE_UPGRADE` 两个环境变量、挂载、元数据的哪一部分；目标镜像
同理），实际值一律 `%q` 并截断至 64 字节。agent 把 helper 回执的 `error_code` 与 `error` 附在原任务错误句后
上报 PSP（systemd 与 Docker 共用），错误码不变；回执文本按不可信处理：转为合法 UTF-8、不可打印字符换成
空格、整条截断至 2048 字节（协议上限 4096 的一半）并标注。systemd helper 写入回执的原因均为固定句子，
仅回滚恢复失败时附带 `config/version` 的内容（≤128 字节）与版本号，不含凭据、端点或文件路径。
PSP main（d2168f86）只把原因存进任务行，升级状态与对话框都不返回它；要在 PSP 里看到原因，需 PSP 分支
`kazuha/agent-upgrade-error-detail`（状态带 `result_error_code`/`result_error`，对话框显示）合并发布，且应不晚于
含此改动的节点版本发布，README 的说法才对匹配版本的运维者成立。

这里的 crash window 必须精确描述，不能笼统宣传“exactly once”：claim 提交前崩溃不会执行；claim
提交后、terminal 提交前崩溃会留下 `running`。实现 `TaskRecoverer` 的 kind 在重启后查询/恢复真实结果；
没有 recovery contract 的 kind 终结为显式 `indeterminate`，绝不盲目再执行。只有下游支持 task ID
幂等键或可查询结果时，外部副作用才能获得 exactly-once 效果；本 journal 保证的是身份唯一、终态不可变、
结果可靠重放和“不把未知伪装成失败”。handler 必须响应传入的 context；关停取消期间没有返回确定结果的
handler 保持 `running`，已返回确定结果则用短时独立 context 尽力提交终态。

schema v7 中没有 kind/input identity 的旧 `task_result` 无法安全升级为新终态。v8 migration 会把原始行
改成合法 task ID 不可能碰撞的取证 key、标记 delivered 并仅留在本机，同时产生不含原始 payload（只含
task ID、长度、SHA-256）的 `legacy_task_result_quarantined` Issue。v8 是单向 migration；旧 binary 会拒绝
打开更新后的数据库，回滚程序必须同时恢复升级前备份，不能拿旧 binary 直接读 v8。

schema v9 增加不可变 `not_after_ms` 与每次领取的随机 claim token。v8 的五种 journal 状态、
输入、终态及原始 outbox bytes 原样保留；不得重新执行 v8 的旧结果隔离。v9 同样是单向升级，
旧程序不能读取更新后的 DB。

Node 的 deadline 接收/执行保护已实现：同一进程共享控制面时间区间，只在完整、合法 HTTP
响应后建立新 anchor；Linux 使用 CLOCK_BOOTTIME，macOS 使用 CLOCK_MONOTONIC_RAW，均包含
休眠时间。Windows 目前没有核验过的误差边界，禁用 expiry capability，但代理 core、心跳、
配置收敛和结果投递不因此停用。生产默认 anchor/RTT 上限各 30 秒、uncertainty 1 秒是显式运维
保护余量，**不是硬件精度或 SLA 保证**。重启不从本地墙钟/序列化 anchor 恢复启动授权。

- 已知 `received` 只在新鲜 upper < deadline 时原子领取，handler 前再次采样；失效时仅由
  仍确定没有调用 Execute 的 live owner 用精确 token 释放本次领取。进程崩溃后的 `running`
  仍走原 Recover 契约，绝不靠过期把它重新开放为 received
- 新鲜 lower >= deadline 才能把可信 received 原子变成 `task_expired_before_start` 并写 outbox；
  区间重叠或时钟失效时保持等待。合法开始后的晚完成仍提交真实结果
- 未知 task 没有 journal 且无法证明启动授权时，不插入 received、不捏造 expired terminal，
  只写有界、去重的 `task_replay_fenced` Issue；已有 terminal 不依赖时钟直接重放原结果
- 时间 counter 或 server timestamp 回退会失效 anchor；保留曾经证明的历史 lower floor，
  不能因没有中途采样而复活旧授权。该保护**不检测 DB/VM 快照回滚或双端同时恢复**

PSP 当前引用已发布 beta2 的兼容任务协议；远程升级的新实现需本仓支持版本先发布、人工引导旧节点后才能
运行，不能把 queued 状态当作 beta2 已获得升级能力。下述通用 restore/retention 风险仍存在，不能宣传已完成。

以下是已完成的任务保护与仍需运营管理的长期边界；不要把本期升级扩展成自动快照恢复框架：

- PSP 已实现 per-agent queued + offered 的硬 quota（256 行 / 16 MiB 原始 args），同一 owner-lock
  事务保证新建/下发/完成并发不越界；不能把该 active 上限误认为 terminal journal retention
- Node expiry 字段与未 claim / 已 running / 已 terminal 的保护，以及 PSP deadline-aware
  offer/result 连接已实现；同 schema 的程序回退不等于两端数据库/VM restore 保证
- Node terminal journal 与 PSP terminal record 各自按时间和数量的 retention；当前 ACK 已去掉
  Node outbox 的第二份 payload，但 journal 会永久保留终态
- PSP task minter 使用每进程新 CSPRNG issuer，而非可恢复的数据库自增号；不能因此承诺对运行中 VM
  快照还原安全。restore 不得在 Node retention 或最长离线窗口内重用历史 ID，否则会触发身份冲突
  或取回旧 terminal result

## 4. 十条不要

1. **不要把 email 或任何派生串当主键**——包括 `partKey.canon()`,它是**位置相关**的
2. **不要加 `requires_config_version >= N` 的门**
3. **不要给三态字段加 `omitempty`**（`headroom_bytes` 的 `null`/`0`/`N` 必须可分辨）
4. **不要让心跳在没有流量时跳过**（上游 V2bX 正是这样翻的车）
5. **不要让 `NodeReport` 写 `desired_*`**;健康探测目标只能来自期望文档
6. **不要把版本差当存活信号**——失联判定是 PSP 侧的 `last_seen`
7. **不要在 `rejected` 上无限重试而不超时**——它是唯一「重试同一内容无用」的终态
8. **不要让一台 agent 服务多个 panel 作用域**
9. **不要把时间戳或版本号放进 ETag**——ETag 是纯内容
10. **不要把「断网」当成放行的理由**。条目缺席 = 保持上次的 `(baseline, headroom)`,
    **没有 TTL,永不解释成无限额**;`unconfigured` 也不等于无限额

## 5. 怎么验收

**C2 已通过。** 在 PSP 仓库运行：

```bash
PSP_LIVE_NODE_REPO=/absolute/path/to/Passwall-Node \
  go test ./internal/service/nodesync -run TestLive_RealNodeAgentContract -v
```

它启动本仓库的 `cmd/contract-agent`，不是 PSP 侧假造一个客户端；两轮覆盖 HTTP、SQLite、
apply、report 与 PSP `PanelClient` 投影。B3 后仍应保留这条为跨仓发布闸门。

本仓库的 `.github/workflows/psp-contract.yml` 在触及 PSP 所读内容的 main push 与 PR 上，用 **PSP main** 的
四个 `TestLive_RealNode*` 测试（经 PSP 的 `check-go-results.mjs --profile node-wire-v1` 判定）
和三个漂移包（version 向量、安装器前置命令、core 目录）检查候选节点。它是**早期预警，不是必需检查**：
PSP main 变红，或本仓库有意先行的契约变更在 PSP 跟进之前，都会让它变红；由作者判断是哪一种。

## 6. 协议是公开契约

`protocol/` 里的类型是**对外承诺**。目标是别人也能用这个后端，代价是：
协议要对外文档化、保持稳定，破坏性变更要走废弃周期。
**这是一项长期成本，接受它是这个项目的前提之一。**

本仓自有代码（包括 `protocol` 与 `corecatalog`）已采用 Apache-2.0，PSP 仍保持 AGPLv3。
原生发行档包含 `LICENSE` / `NOTICE`，两种 Docker 构建均将其放入
`/usr/share/licenses/passwall-node/` 并声明 OCI license 标签。独立下载的 Xray / sing-box
各自保留 MPL-2.0 / GPL-3.0-or-later，重分发包含内核的数据目录或预热镜像需另行履行其许可。
这些说明不等于完整第三方许可审计；详情见 README 的 Licence 节。

改协议之前先读 PSP 的 `docs/psp-node-agent.md` §8.5「关掉了哪些选项」——
有些门是**永久关闭**的，重新打开需要一次破坏性协议升级。
