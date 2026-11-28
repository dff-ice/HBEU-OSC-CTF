---
title: "2026年11月solar应急响应公益月赛 - Reverse - SolarSec 202611 驱动逆向与已知明文解密"
type: writeup
date: 2026-11-28
authors: ["党樊樊"]
competition: "2026年11月solar应急响应公益月赛"
category: "Reverse"
description: "解码驱动隐藏代码段，利用 DOCX 文件头恢复 LCG 状态并离线解密。"
comments: true
---

# SolarSec 202611 驱动逆向与已知明文解密

> 比赛：2026年11月solar应急响应公益月赛　方向：Reverse　作者：党樊樊（1ce战队）
>
> 本文整理自 1ce 战队原始解题记录，仅对赛事授权附件进行离线分析。正文已移除真实 Flag、回执令牌和账号；随文提供原始题目附件，解密后的文档仅在本地生成。

## 题目信息

- **题目编号：** Reverse1。
- **题目目标：** 分析两个 Windows 驱动和辅助程序，恢复加密 Word 文档。
- **关键线索：** 隐藏代码节、`RDSEED` 的 VM-exit 分发路径，以及 DOCX 的 ZIP 文件头。

原始题目附件：[solarsec-202611.zip](assets/solarsec-202611.zip)。压缩包包含下表中的全部四个文件，下载后可在 PowerShell 中解压：

```powershell
Expand-Archive -LiteralPath .\solarsec-202611.zip -DestinationPath .\solarsec_202611
Set-Location .\solarsec_202611
```

| 文件 | 大小 | 用途 |
| --- | ---: | --- |
| `solarsec_202611.sys` | 32,152 字节 | 包含 VMX 框架与文件加密代码的主驱动 |
| `solarsec_hackerdrv_202611.sys` | 25,496 字节 | 提供辅助通信和内存映射接口的驱动 |
| `solarsec_hackerexe_202611.exe` | 12,080,640 字节 | 带保护的用户态辅助程序 |
| `flag.docx.enced` | 44,298 字节 | 待恢复的加密文档 |

分析环境为 Windows、Ghidra 12.2 Headless、JDK 25 和 Python。代码段解码使用 `pefile`；最终解密脚本只依赖 Python 标准库。

本文地址采用主驱动首选映像基址 `0x140000000`。例如 VA `0x140009130` 对应 RVA `0x9130`，并非文件偏移 `0x9130`。

## 解题思路

先从辅助程序定位加密触发路径，再静态解码主驱动的 `vmx_seg1` 节并还原按 32 位块运行的加密算法。DOCX 的 ZIP 签名提供一个已知明文块，可恢复第一个 LCG 状态并递推后续状态。最后以完整 ZIP CRC、Word XML 和文件哈希验证解密结果。

## 分析与复现

### 从辅助程序定位加密入口

前期观察到辅助程序启动后只输出服务状态。此前从其运行内存中恢复的部分代码表明，它的键盘线程监听 `Esc` 和 `F5`。按 F5 后会进入攻击流程，通过设备 `\\.\pipe_device` 发送两个 IOCTL：

```text
0x222AA8
0x222EEC
```

流程中使用 `RASHOMON` 作为内存标记。原始解题记录中的动态尝试停在这一步，显示 `solar_hacker:hack failed0!`。这个错误表示标记检查失败，不能把它直接当作文件解密失败，也不能仅凭该错误确定驱动初始化失败的完整原因。

继续阅读辅助程序逻辑，可以看到 F5 流程读取的是 `./flag.docx`，输出的是 `./flag.docx.enced`。因此，这条路径用于加密文档。辅助程序还会修改主驱动中的一段代码，并执行特殊的 `RDSEED` 指令触发 VM-exit。

静态分析主驱动时，在 RVA `0x8390` 的 VM-exit 分发函数中可见以下判断，整理后的逻辑为：

```c
if (exit_reason == 0x3d) {             // RDSEED VM-exit
    uint64_t arg = saved_argument;    // 从保存的执行状态中取得调用参数
    if ((arg >> 32) == 0x1faded) {
        encrypt_file((uint32_t)arg);  // RVA 0x9130
    }
}
```

`0x1FADED` 是触发标记，低 32 位传递文件长度。它把 VMX 分发路径与真正的文件加密函数连接起来。

最终恢复文件所需的是这个加密函数及附件本身，整个求解过程可以离线完成。

### 解码 vmx_seg1

主驱动包含 `vmx_seg0` 和 `vmx_seg1` 两个自定义节。`vmx_seg0` 能正常反汇编，而 `vmx_seg1` 在磁盘上的字节无法形成合理的函数。第一次直接分析时，Ghidra 在 `0x140009130` 处遇到无效指令，无法恢复控制流。

需要先解码从 RVA `0x9000` 开始的 `0x380` 字节。每四个字节使用以下变换，所有加减结果截断为 8 位：

```python
decoded[i + 0] = ((encoded[i + 0] ^ 0xAA) + 1) & 0xFF
decoded[i + 1] = ((encoded[i + 1] ^ 0xBB) - 2) & 0xFF
decoded[i + 2] = ((encoded[i + 2] ^ 0xCC) + 3) & 0xFF
decoded[i + 3] = ((encoded[i + 3] ^ 0xDD) - 4) & 0xFF
```

在目标函数入口处，可以直接验证变换结果：

```text
RVA 0x9130 原始字节：22 F5 ED D1
解码后字节：        89 4C 24 08
对应指令：          mov dword ptr [rsp + 8], ecx
```

以下脚本可生成解码后的 PE 副本，原始驱动保持不变。假设脚本和原始驱动位于当前目录，先执行 `python -m pip install pefile`，再运行：

```python
from pathlib import Path
import pefile

source = Path("solarsec_202611.sys")
image = bytearray(source.read_bytes())
pe = pefile.PE(data=bytes(image))
raw_offset = pe.get_offset_from_rva(0x9000)

keys = (0xAA, 0xBB, 0xCC, 0xDD)
adjustments = (1, -2, 3, -4)
for i in range(0x380):
    image[raw_offset + i] = (
        (image[raw_offset + i] ^ keys[i % 4]) + adjustments[i % 4]
    ) & 0xFF

Path("target_decoded.sys").write_bytes(image)
```

将副本重新导入 Ghidra。Headless 的基本导入命令如下，项目目录需提前创建：

```powershell
New-Item -ItemType Directory -Path .\ghidra_projects -Force | Out-Null
& 'C:\ghidra_12.2_PUBLIC\support\analyzeHeadless.bat' `
    "$PWD\ghidra_projects" SolarSecDecoded `
    -import "$PWD\target_decoded.sys" `
    -analysisTimeoutPerFile 180
```

解码后，RVA `0x9130` 可以正常反编译。其调用的 RVA `0x9000`、`0x9057`、`0x90CA` 和 `0x90FF` 一组函数实现大整数运算、模乘和模幂；文件内容的变换集中在 RVA `0x925B` 至 `0x92C5`。

### 还原加密算法和文件结构

下面是根据反汇编整理的核心伪代码。所有 `uint32_t` 运算均按模 `2^32` 截断：

```c
uint32_t size_aligned = (size + 15) & ~15;
uint32_t seed = rdrand32() ^ (uint32_t)rdtsc();
uint32_t exponent = rdrand32();

uint64_t modulus = 0xDAC5241C12F669E7;
uint64_t public_value = 0x368F29778E42CF79;
uint64_t wrapped_a = powmod(13, exponent, modulus);
uint64_t wrapped_b = mulmod(
    seed, powmod(public_value, exponent, modulus), modulus
);

for (uint32_t offset = 0; offset < size_aligned; offset += 4) {
    seed = seed * 0x41C64E6D + 0x114514;
    uint32_t word = read_le32(buffer + offset);
    word = rol32(word, 13);
    word ^= seed;
    word += 0xC001BABE;
    write_le32(buffer + offset, word);
}

// 紧接着加密数据写入 26 字节尾部。
write_le64(trailer + 0x00, wrapped_a);
write_le64(trailer + 0x08, wrapped_b);
write_le32(trailer + 0x10, size);
memcpy(trailer + 0x14, "LOCKED", 6);
```

文件内容使用线性同余生成器（LCG）产生的 32 位状态逐块加密。尾部则用模幂运算封装初始种子；此结构具有 ElGamal 式的乘法密钥封装形式。

每个块的关系可写成：

```text
A = 0x41C64E6D
B = 0x00114514
K = 0xC001BABE

S_i = (A * S_(i-1) + B) mod 2^32
C_i = ((ROL32(P_i, 13) XOR S_i) + K) mod 2^32
```

这里 `S_0` 是初始种子，块编号从 1 开始，`P_i` 和 `C_i` 均为按小端读取的 32 位整数。

附件的尾部恰好符合该结构：

```text
D2 C4 1B 5C 5C 22 38 86
4A 9C 26 3F 81 78 F6 98
E6 AC 00 00
4C 4F 43 4B 45 44
```

| 尾部偏移 | 长度 | 解释 | 本附件中的值 |
| --- | ---: | --- | --- |
| `+0x00` | 8 | `wrapped_a`，小端 | `0x8638225C5C1BC4D2` |
| `+0x08` | 8 | `wrapped_b`，小端 | `0x98F678813F269C4A` |
| `+0x10` | 4 | 原始文档长度，小端 | `0xACE6`，即 44,262 |
| `+0x14` | 6 | 文件标记 | `LOCKED` |

原始长度向上对齐至 16 字节后为 44,272，增加了 10 字节对齐空间。再加上 26 字节尾部，得到 44,298，与附件大小完全一致。恢复时只需保留原始长度，无需假定对齐空间采用何种填充方案。

### 利用 DOCX 文件头恢复状态

虽然种子由硬件随机数和时间戳混合生成，但文件内容的加密方式暴露了一个已知明文攻击入口。

普通 DOCX 是 ZIP 容器。本附件可以尝试使用 ZIP 本地文件头签名作为前四字节：

```text
字节：50 4B 03 04
小端整数：P_1 = 0x04034B50
```

加密附件前四字节为 `39 9C 7E 2C`，即：

```text
C_1 = 0x2C7E9C39
```

从加密公式移项，可直接得到第一次加密使用的 LCG 状态：

```text
S_1 = ((C_1 - K) mod 2^32) XOR ROL32(P_1, 13)

(C_1 - K) mod 2^32 = 0x6C7CE17B
ROL32(P_1, 13)     = 0x696A0080
S_1               = 0x0516E1FB
```

只要得到 `S_1`，就可以按 LCG 递推式生成后续所有状态，并对每个块执行逆运算：

```text
P_i = ROR32(((C_i - K) mod 2^32) XOR S_i, 13)
```

如果还要恢复初始种子，由于 `A` 为奇数，它在模 `2^32` 下存在乘法逆元：

```text
A^(-1) mod 2^32 = 0xEEB9EB65
S_0 = ((S_1 - B) * A^(-1)) mod 2^32
    = 0x472DF423
```

这样就能绕过尾部的密钥封装，直接恢复正文。尾部两个 64 位值不需要求离散对数，`RASHOMON` 也无需作为密码尝试。

ZIP 文件头在这里是用于推导的明文假设；解出后对整个 ZIP 容器的 CRC 校验全部通过，才构成该假设正确的验证。

## 核心代码

将下方完整代码保存为 `solarsec-solve.py`，放到解压后的题目目录中。使用 Python 3.8 或更新版本，仅依赖标准库。脚本校验文件尾、长度、ZIP CRC，并统计 Word 文本中的 Flag；公开输出已脱敏。

```python
# SPDX-License-Identifier: GPL-3.0-only
"""Recover the SolarSec DOCX using its known ZIP signature (standard library only).

Usage: python solarsec-solve.py path/to/flag.docx.enced [--out restored.docx]

Driver RVA 0x9130 encrypts each little-endian uint32 using:
    state = state * 0x41c64e6d + 0x114514       (mod 2**32)
    cipher = (rol32(plain, 13) ^ state) + 0xc001babe (mod 2**32)
The first plaintext word, b'PK\x03\x04', reveals the first state.
The last 26 bytes contain two uint64 values, the original uint32 size,
and b'LOCKED'. The modular-arithmetic key wrapper is unnecessary here.
"""

import argparse
import io
from pathlib import Path
import re
import struct
import xml.etree.ElementTree as ET
import zipfile

MASK = 0xFFFFFFFF
A = 0x41C64E6D
B = 0x114514
C = 0xC001BABE


def rol32(value, count):
    return ((value << count) | (value >> (32 - count))) & MASK


def recover(data):
    if len(data) < 30 or data[-6:] != b"LOCKED":
        raise ValueError("Missing LOCKED trailer")
    original_size = struct.unpack_from("<I", data, len(data) - 10)[0]
    padded_size = (original_size + 15) & ~15
    if original_size < 4 or padded_size + 26 != len(data):
        raise ValueError("Invalid trailer size")

    cipher0 = struct.unpack_from("<I", data)[0]
    state1 = ((cipher0 - C) & MASK) ^ rol32(0x04034B50, 13)
    state0 = ((state1 - B) * pow(A, -1, 1 << 32)) & MASK
    state = state0
    plaintext = bytearray()
    for offset in range(0, padded_size, 4):
        state = (state * A + B) & MASK
        cipher = struct.unpack_from("<I", data, offset)[0]
        value = ((cipher - C) & MASK) ^ state
        plain = rol32(value, 19)  # rotate right by 13
        plaintext.extend(struct.pack("<I", plain))
        if ((rol32(plain, 13) ^ state) + C) & MASK != cipher:
            raise ValueError("Encryption round-trip mismatch")

    result = bytes(plaintext[:original_size])
    with zipfile.ZipFile(io.BytesIO(result)) as archive:
        bad_member = archive.testzip()
        if bad_member is not None:
            raise ValueError("ZIP CRC mismatch: " + bad_member)
        root = ET.fromstring(archive.read("word/document.xml"))
        text = "".join(
            node.text or ""
            for node in root.iter("{http://schemas.openxmlformats.org/wordprocessingml/2006/main}t")
        )
    flags = re.findall(r"flag\{[^}]+\}", text)
    return result, state0, state1, flags


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    parser.add_argument("--out", type=Path, default=Path(__file__).with_name("flag.docx"))
    args = parser.parse_args()
    result, state0, state1, flags = recover(args.input.read_bytes())
    args.out.write_bytes(result)
    print(f"Initial seed: 0x{state0:08x}; first state: 0x{state1:08x}")
    print(f"Restored {len(result)} bytes; all ZIP CRCs passed: {args.out}")
    print(f"Flag matches: {len(flags)} (redacted)")


if __name__ == "__main__":
    main()
```

## 结果验证


在解压后的题目目录中，将“核心代码”一节完整保存为 `solarsec-solve.py`，与 `flag.docx.enced` 放在一起，然后执行：

```powershell
python .\solarsec-solve.py .\flag.docx.enced --out .\flag.docx
```

脚本输出：

```text
Initial seed: 0x472df423; first state: 0x0516e1fb
Restored 44262 bytes; all ZIP CRCs passed: flag.docx
Flag matches: 1 (redacted)
```

恢复后的文件可以作为 ZIP 打开。脚本通过 `ZipFile.testzip()` 校验全部成员，随后从 `word/document.xml` 的 Word 文本节点检查 Flag，终端只输出匹配数量。恢复后的本地文档包含完整题目结果，不应提交到公开仓库。

复核用 SHA256：

```text
solarsec_202611.sys
4a81d53fff86510fb491e4db012ed992fc7281afed6815b6dde7e569c70d0625

flag.docx.enced
17fc5ffe71a5862247a89e1d2af2f304a4814a3ec9778394d2aeb6b1e892483d

恢复后的 flag.docx
5218c96f6f14260f04152a79fb7a75908cf12a864e83bcee152e2de50c1bb403
```

## 复盘与经验

隐藏代码段经过固定字节变换后可以静态恢复；VMX 机制只是触发加密函数的运行环境。文件内容的真正弱点在于：单个已知的 32 位明文块能够完整泄露该块使用的 LCG 状态，而后续状态可以确定性递推。即使额外封装了初始种子，也无法阻止从正文恢复这条状态序列。

- **容易踩的坑：** 将 RVA 当作文件偏移、直接分析未解码代码，或把加密入口的报错误判为解密失败。
- **改进方向：** 将隐藏代码解码、文件尾解析、全量 CRC 和哈希复核串联，减少动态运行驱动的必要性。

## 参考资料

- 1ce 战队原始解题记录 `1ce.md` — 本文的分析过程、地址、算法与实验结果来源，公开稿由党樊樊整理。
- [Python zipfile 文档](https://docs.python.org/3/library/zipfile.html) — ZIP 容器读取及 `ZipFile.testzip()` 校验。
- [仓库投稿要求](https://github.com/HBEU-OSC/HBEU-OSC-CTF#比赛-wp-投稿) — 文档 CC BY-SA 4.0，代码 GPLv3。
