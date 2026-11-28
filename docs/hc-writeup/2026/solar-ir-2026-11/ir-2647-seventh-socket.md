---
title: "2026年11月solar应急响应公益月赛 - Misc - IR-2647「第七插口」抓包分析"
type: writeup
date: 2026-11-28
authors: ["党樊樊"]
competition: "2026年11月solar应急响应公益月赛"
category: "Misc"
description: "从 PDU 回执、NAT 和 Trace 串联消息队列与域控的实际执行证据。"
comments: true
---

# IR-2647「第七插口」抓包分析

> 比赛：2026年11月solar应急响应公益月赛　方向：Misc　作者：党樊樊（1ce战队）
>
> 本文整理自 1ce 战队原始解题记录，仅对赛事授权附件进行离线分析。正文已移除真实 Flag、回执令牌和账号；随文提供原始题目附件，供离线复现证据链。

## 题目信息

- **题目编号：** Misc1，工单 IR-2647。
- **题目描述：** 研发楼 N7 机柜断续告警，需要从维修台样包与主抓包识别有效插排上报，再关联消息队列和域控执行证据。
- **附件与环境：** `pdu-bench.pcapng`、`relay7.pcapng` 及赛事提供的题目说明；Wireshark / TShark（本次复核为 4.6.2），解压归档可使用 Python 3 标准库。
- **关键线索：** 多个同型号设备复用上报序号，主机告警中混有被阻断流和已批准诊断活动。

原始题目附件：

- [题目说明（原 README 内容）](assets/ir-2647-readme.txt)
- [维修台样包 pdu-bench.pcapng](assets/pdu-bench.pcapng)
- [主抓包 relay7.pcapng](assets/relay7.pcapng)

文中的主机、规则和 CVE 编号均按赛事附件记录描述。`CVE-2026-119967` 与 `CVE-2026-118146` 仅表示题目内置规则的映射值，本文未据此认定现实产品存在同编号漏洞。

## 解题思路

按“维修台协议样本 → DHCP 租约 → 请求与回执 → 网关上报指纹 → NAT / TLS random → Trace 派发 → 主机执行 → 域控会话”建立证据链。每一步使用可跨记录匹配的字段，不能仅凭时间相近、端口相同或签名命中认定利用成功。


本案有效插排上报来自 **PDU-N7-0481**。有效设备在 DHCP 租约中对应 `10.44.40.27`；上报启动标识为 `3e2969d540a3c644`，序号为 `1`，回执令牌为 `[有效回执令牌 B，12 字节，已脱敏]`。网关记录的上报指纹为 `47566f695c30683e`，并将它关联到 NAT 映射 `p-1be8` 和 Trace `t-672a9e1b-9b31`。

后续派发命中 `QUEUE-02` 上的消息队列漏洞规则并产生未批准映像执行证据，规则映射为 `CVE-2026-119967`。域控侧的异常执行发生在 `DC-01`，对应规则映射为 `CVE-2026-118146`；执行 ActivityId 为 `de5c1a3f-4219-43f7-aafd-af790c4ef652`，会话归档引用为 `rs-2e1fd1c701ccb8d4c859`。

## 分析与复现

### 准备：导出 HTTP 归档

将赛事附件放入工作目录。在 Wireshark 中打开 `relay7.pcapng`，通过“文件 → 导出对象 → HTTP”保存归档；也可以在 PowerShell 使用 TShark：

```powershell
$tshark = 'C:\Program Files\Wireshark\tshark.exe'
New-Item -ItemType Directory -Force -Path .\http-objects | Out-Null
& $tshark -r .\relay7.pcapng --export-objects 'http,.\http-objects' -q
Get-ChildItem .\http-objects\*.ndjson.gz | Select-Object Name
```

关键导出对象如下；同时存在其他工单和旧端点快照，需按工单与时间选择：

```text
flow_261116_0812.ndjson.gz
endpoint_261116_0812.ndjson.gz
console_261116_0812.ndjson.gz
```

这些文件是 gzip 压缩的 NDJSON，每行一个 JSON 对象。正文后续所称“归档”均指这些导出对象。网络帧号基于原始 `relay7.pcapng`，重新裁剪后可能改变。


### 1. 由维修台样本还原 PDU 报文

`pdu-bench.pcapng` 只有 6 个 UDP 包，位于 `10.44.40.206:51120` 与 `10.44.40.5:55001` 之间。将以太网、VLAN、IP、UDP 头剥离后，载荷以 `a6 7d` 开始。样本中可以对照请求与回执，确认报文含有版本/消息类型、序号、启动标识、序列号及长度标记字段；回执会带回对应的令牌。

主抓包中的 PDU 报文在 UDP 55001 上。Wireshark 显示为 `data` 时，可用以下过滤器定位：

```text
udp.port == 55001 && data.data contains a6:7d
```

### 2. 用 DHCP 租约确认设备，再筛出有效上报

主抓包中 MAC `02:40:00:00:07:4a` 的设备 DHCP 主机名为 `power-node-7`。稍后的 DHCP 请求/应答（帧 **19773**、**19786**）将其租约指向 `10.44.40.27`。该设备的 PDU 报文携带序列号 `PDU-N7-0481`。抓包里也有其他同型号设备及重复序号，因此不能只凭序号判断哪条上报有效。

对 `10.44.40.27` 的上报检查发现，序号 `1` 有两条候选报文：

- 帧 **23029**：启动标识 `3e2969d540a3c644`，序号 `1`，令牌为 `[候选令牌 A，12 字节，已脱敏]`；未见对应回执。
- 帧 **23033**：启动标识相同、序号相同，令牌为 `[有效回执令牌 B，12 字节，已脱敏]`。
- 帧 **23034**：服务端回执回带帧 23033 的 12 字节令牌，确认这一条是被接受的有效上报。

随后网关的 HTTP 遥测请求（帧 **23182**）携带 `X-PDU-Ref: 47566f695c30683e`，JSON 中为 `serial=PDU-N7-0481`、`job=J-0421`、`sample=780`、`socket=7`。同一 TCP 流的 HTTP `202 Accepted` 响应带有 `X-Flow-Trace: t-672a9e1b-9b31`；流量归档也把该上报指纹和 `PDU-N7-0481` 对应起来。

### 3. 关联网关 Trace 与 NAT 映射

以下外网地址已统一替换为文档示例地址 `198.51.100.10` 和 `203.0.113.10`；在原始附件中复现时，应先按帧 21780 或 ClientHello random 读取原值，再替换显示过滤器中的地址。

`flow_261116_0812.ndjson.gz` 中的 gateway 记录将以下字段关联在一起：

- 设备：`PDU-N7-0481`
- 上报指纹：`47566f695c30683e`
- `map_id`：`p-1be8`
- `trace`：`t-672a9e1b-9b31`
- ClientHello random：`adeb8a83471985fc2b58da1295f2aa708122b5bcff714a370f6ac51eb82ff28f`

主抓包帧 **21780** 的 TLS ClientHello random 与归档值一致。相应 NAT 记录显示原始连接为 `10.44.40.27:51234 → 203.0.113.10:443`，映射后为 `198.51.100.10:62018 → 203.0.113.10:443`。虽然抓包中存在共用映射端口、时间窗口相近的候选流，ClientHello random 与 gateway 记录的精确匹配将该活动定位到 `p-1be8`。

派发归档用同一个 Trace `t-672a9e1b-9b31` 将网关上报连接到消息队列流 `mq-6d41-02`，目标为 `10.44.21.32:1801`。

### 4. 判断消息队列主机上的实际执行

端点归档显示 `10.44.21.32` 是 `QUEUE-02`，运行 Windows Message Queuing，资产更新轨道为 `oct-baseline`，缺少相关 11 月更新。规则集将 `MQM-48E` 对应到网络 RCE，公告编号为 `CVE-2026-119967`。

决定性证据不是单独的规则命中，而是同一流 `mq-6d41-02` 上 `QUEUE-02` 的进程启动记录：父进程 `mqsvc.exe`，映像类别 `unapproved_image`，效果为 `process_execution`。因此异常执行主机是 **QUEUE-02**。

归档中的相邻候选流可排除：`mq-6d41-03` 命中在 `QUEUE-03`，结果是 `blocked`；`QUEUE-03` 的进程记录是已证明的计划健康探测（`approved_diagnostic` / `scheduled_health_probe`）。不能将它与 QUEUE-02 的实际执行混为一谈。

### 5. 判断域控上的实际执行及对应会话

规则集把 `ADS-33C`（Windows Active Directory Domain Services，已认证网络 RCE）映射到 `CVE-2026-118146`。资产记录显示 `DC-01` 位于 `oct-baseline`，缺少相关 11 月更新；`DC-02` 位于 `nov-baseline`，已有相关更新。

端点归档中，`DC-01` 的 ActivityId `de5c1a3f-4219-43f7-aafd-af790c4ef652` 同时关联到：

- `ADS-33C` 规则命中（结果为 `inspect`）；
- `[域服务账号，已脱敏]` 的目录认证记录（`accepted`）；
- `host_effect=process_execution`，映像类别为 `unapproved_image`。

主机执行结果证明异常执行发生在 **DC-01**。控制台会话归档中，相同 ActivityId 对应一条 `recorded` 会话，账号为 `[系统账号，已脱敏]`，其 `replay_ref` 是 `rs-2e1fd1c701ccb8d4c859`。

其他 DC 记录不构成这次异常执行：`DC-02` 的效果是 `blocked_by_policy`；另一个 `DC-01` 活动的效果是 `scheduled_diagnostic`，映像为 `approved_diagnostic`。这与实际执行事件区分开来。

## 核心代码


原始解题使用 Wireshark 过滤器定位网络证据，并读取导出的流量、端点及会话归档完成关联。常用显示过滤器如下：

```text
# PDU 自定义 UDP 协议
udp.port == 55001 && data.data contains a6:7d

# 有效租约设备的 PDU 流量
ip.addr == 10.44.40.27

# 网关遥测 HTTP
http.host == "gw-03.control.fable.test" && http.request.uri == "/telemetry/v2/report"

# TLS 候选 ClientHello
ip.addr == 198.51.100.10 && tcp.port == 62018 && tls.handshake.type == 1

# 消息队列派发
ip.addr == 10.44.21.32 && tcp.port == 1801
```

将下方完整 Python 代码保存为 `inspect-archives.py`，在导出目录的上一级执行 `python .\inspect-archives.py`，筛出与已确认链路关联的记录。仅打印取证必要字段，账号和回执令牌不输出。它用于辅助阅读归档，不替代协议分析和证据判断。

```python
import gzip
import json
from pathlib import Path

targets = {
    "device_serial": "PDU-N7-0481",
    "map_id": "p-1be8",
    "trace": "t-672a9e1b-9b31",
    "flow_id": "mq-6d41-02",
    "activity_id": "de5c1a3f-4219-43f7-aafd-af790c4ef652",
    "rule": {"MQM-48E", "ADS-33C"},
}
allowed = {
    "type", "host", "device_serial", "map_id", "trace", "flow_id",
    "activity_id", "replay_ref", "rule", "advisory", "parent", "effect",
    "image_class", "result", "state", "pdu_ref", "client_hello_random",
}
for path in sorted(Path("http-objects").glob("*_261116_0812.ndjson.gz")):
    count = 0
    with gzip.open(path, "rt", encoding="utf-8") as stream:
        for line in stream:
            row = json.loads(line)
            if any(
                row.get(key) in expected if isinstance(expected, set)
                else row.get(key) == expected
                for key, expected in targets.items()
            ):
                count += 1
                print(json.dumps({k: v for k, v in row.items() if k in allowed},
                                 ensure_ascii=False))
    print(f"{path.name}: {count} matching records")
```

## 结果验证


| 字段 | 答案 |
|---|---|
| 涉事插排序列号 | `PDU-N7-0481` |
| 有效租约对应设备的序列号 | `PDU-N7-0481` |
| 有效上报的启动标识（线上顺序） | `3e2969d540a3c644` |
| 有效上报的序号 | `1`（`0x0001`） |
| 有效上报的回执令牌（12 字节） | `[有效回执令牌 B，12 字节，已脱敏]` |
| 网关记录的上报指纹（SHA-256 前 16 位） | `47566f695c30683e` |
| 校时后命中的 NAT `map_id` | `p-1be8` |
| 网关完整 `X-Flow-Trace` | `t-672a9e1b-9b31` |
| 出现异常执行的消息队列主机 | `QUEUE-02` |
| 消息队列 CVE | `CVE-2026-119967` |
| 出现异常执行的域控 | `DC-01` |
| 域控 CVE | `CVE-2026-118146` |
| 域控执行事件 ActivityId | `de5c1a3f-4219-43f7-aafd-af790c4ef652` |
| 关联会话 `replay_ref` | `rs-2e1fd1c701ccb8d4c859` |

验证应同时满足以下条件：有效请求收到匹配的 12 字节令牌回执；gateway 记录的设备、指纹、NAT 映射和 TLS random 一致；同一 Trace 派发到 `mq-6d41-02`；该流在 `QUEUE-02` 上产生未批准映像的实际执行；`DC-01` 的规则、认证、执行与会话归档使用同一 ActivityId。完整回执令牌仅在本地原始附件中核对。

本次整理用原始抓包复核了帧 21780、23029、23033、23034、23182，并从 HTTP 对象重新导出、读取三份归档，确认关键关联字段。随文提供的原始抓包保留赛事证据；HTTP 归档可按前述步骤从主抓包导出，无需额外下载。

## 复盘与经验

- **关键知识点：** 自定义二进制协议、DHCP 身份确认、NAT 归因、TLS ClientHello random、跨日志活动关联。
- **容易踩的坑：** 相同序号并不等于同一有效上报；签名命中只说明规则观察到特征，需结合主机执行效果。相邻候选流、被阻断活动和计划诊断均需逐项排除。
- **改进方向：** 为每个候选建立“身份、上报、回执、映射、派发、执行、会话”对照表；保留帧号和关联 ID，避免只靠时间窗口推断。

## 参考资料

- 1ce 战队原始解题记录 `1ce.md` 与赛事附件题目说明 — 题目事实及分析结论来源，公开稿由党樊樊整理。
- [Wireshark 导出数据说明](https://www.wireshark.org/docs/wsug_html_chunked/ChIOExportSection.html) — 从 HTTP 会话导出归档。
- [TShark 手册](https://www.wireshark.org/docs/man-pages/tshark.html) — `-r`、`-Y`、`-T fields` 与 `--export-objects` 用法。
- [仓库投稿要求](https://github.com/HBEU-OSC/HBEU-OSC-CTF#比赛-wp-投稿) — 文档 CC BY-SA 4.0，代码 GPLv3。
