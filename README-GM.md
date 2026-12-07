# PuTTY 国密（GM / ShangMi）支持说明

本分支 `feature/sm-algorithms` 基于 PuTTY 0.85（tag `upstream/0.85`），
为 SSH-2 增加国密算法，协议行为以 **openEuler OpenSSH（SMx 扩展补丁
`feature-add-SMx-support.patch`）** 为参考实现，可直接与 openEuler 24.03 LTS
等发行版自带的 `sshd` / `ssh` 互通。

## 1. 支持的算法

| 用途 | SSH 算法名 | 配置界面中的名称 | 实现要点 |
|---|---|---|---|
| 密钥交换 | `sm2-sm3` | `SM2 key exchange (GM)` | 复用 PuTTY 的通用 ECDH 消息流程（`KEXTYPE_ECDH`）；SM2 曲线上的密钥协商按 GM/T 0003.3（与 openEuler `kexsm2.c` 相同：`w = ⌈(⌈log2 n⌉/2)⌉ - 1`，`t = (Xd·d + d) mod n`，KDF 取 32 字节，Z 值顺序随客户端/服务端角色互换）；交换哈希为 SM3 |
| 主机密钥 / 用户公钥 | `sm2` | `SM2 (GM)` | 签名格式 `string "sm2" || string DER{r,s}`，默认用户 ID `1234567812345678`；签名 nonce 采用 RFC 6979 确定性生成（以 SM3(Z‖M) 为输入），每次签名输出可复现；DER 解码为严格最小编码；私钥范围限定 `[1, n-2]` |
| 加密 | `sm4-ctr` | `SM4 (SSH-2 only)` | 128 位分组、CTR 模式，计数器为 128 位大端，密钥流跨分组连续 |
| MAC | `hmac-sm3` | （不可配置，固定排在 MAC 列表首位） | 无 ETM 变体（openEuler 同样只定义了 `hmac-sm3`） |

> 不支持 `sm2-cert`（基于证书的主机密钥 / 用户密钥）。

## 2. 默认协商策略：服务器支持即优先使用国密

PuTTY 的协商由 **客户端的算法列表顺序** 决定。本分支在三个可配置列表中
都把国密项放在最前面，MAC 列表（不可配置）同样把 `hmac-sm3` 放在首位：

- 密钥交换：`sm2-sm3` → NTRU/Curve25519 → ML-KEM 混合 → ECDH → DH → RSA KEX
- 主机密钥：`sm2` → Ed25519 → Ed448 → ECDSA → RSA/DSA（已缓存的主机密钥仍优先）
- 加密：`sm4-ctr` → ChaCha20-Poly1305 → AES-GCM → AES-CTR → …
- MAC：`hmac-sm3` → hmac-sha2-… → …

因此连接 openEuler 这类“默认算法 + 国密”的混合服务器时会自动选中全套国密；
连接不支持国密的服务器时行为与原版一致。

**如果不想优先使用国密**，在 *Connection → Data* 的三个算法列表里把国密项拖到
其他算法之下即可（拖到 `warn below here` 之下则使用前会弹窗告警）。
注意：PuTTY 会把“被省略”的算法自动补回列表，所以只从列表里删掉国密项并不能
禁用它，必须把它放到其他算法**之后**。命令行/会话文件中对应
`KEXList`/`HostKeyList`/`CipherList` 的顺序。

## 3. 密钥

```sh
# 生成 SM2 密钥（固定 256 位；-b 只接受 256）
puttygen -t sm2 -o sm2_key.ppk -C "my gm key"

# 导出为 openEuler ssh-keygen 使用的 OpenSSH 格式，供 authorized_keys / ssh-keygen -l 使用
puttygen sm2_key.ppk -O public-openssh -o sm2_key.pub
puttygen sm2_key.ppk -O private-openssh -o sm2_key_openssh

# 导入 openEuler `ssh-keygen -t sm2` 生成的私钥
puttygen sm2_key_openssh -o sm2_key.ppk
```

脚本中不交互地生成无口令密钥：`--new-passphrase` 指向一个只含换行符的文件
（`puttygen` 的 `-P` 是“修改已有密钥的口令”，不能用来指定新密钥的口令）：

```sh
printf '\n' > /tmp/empty-pass
puttygen -q -t sm2 --new-passphrase /tmp/empty-pass -o sm2_key.ppk
```

Windows 版 PuTTYgen 图形界面的 *Type of key to generate* 中新增了
`SM2 (GM)`。Pageant 可以加载 SM2 密钥并代为签名（已验证 plink 通过 Pageant
完成国密公钥认证）。

openEuler 服务器端参考配置（`sshd_config`，密钥用 `ssh-keygen -t sm2` 生成）：

```
KexAlgorithms +sm2-sm3
Ciphers +sm4-ctr
MACs +hmac-sm3
HostKeyAlgorithms +sm2
PubkeyAcceptedAlgorithms +sm2
HostKey /etc/ssh/ssh_host_sm2_key
```

## 4. 构建与测试

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release      # Unix；加 -DPUTTY_GTK_VERSION=NONE 可不依赖 GTK
cmake --build build -j
```

Windows 目标可用 `cmake/toolchain-mingw.cmake` 交叉编译（已验证全部目标在
`-DSTRICT=ON` 下无警告通过）。单元测试已并入 PuTTY 自带的 `test/cryptsuite.py`
（`python3 test/cryptsuite.py`，需设置 `PUTTY_TESTCRYPT` 指向构建出的 `testcrypt`），
新增：

| 测试 | 内容 |
|---|---|
| `standard_test_vectors.testSM3` | GB/T 32905-2016 标准算例 + 填充/分组边界长度 |
| `standard_test_vectors.testHmacSM3` | RFC 4231 的 HMAC 测试键/消息（期望值由 OpenSSL 生成） |
| `standard_test_vectors.testSM4CTR` | SM4-CTR 已知答案（OpenSSL `enc -sm4-ctr` 生成），含计数器回绕 |
| `crypt.testSM4CTR` | 计数器进位穷举、多次调用切分一致性 |
| `crypt.testSM2` | GB/T 32918.2-2016 签名算例、确定性签名逐字节比对、OpenSSL 签名互验、非法 DER / 非法公钥 / 非法私钥拒绝、PPK 与 OpenSSH 私钥格式 |
| `crypt.testSM2Kex` | 密钥协商已知答案（客户端/服务端两种角色）、非法对端点拒绝、临时密钥对生成的确定性检查 |

互通与稳健性验证情况（服务器为 openEuler 24.03 LTS 容器，`openssh-server-9.3p2-11.oe2403`，
按第 5 节第 1 条打补丁后构建）：

- plink / pscp ↔ sshd：国密-only 与“默认 + 国密”两种服务器配置下的口令认证、SM2 公钥
  认证和数据完整性；把客户端的重协商间隔调到 128 KiB 后，16 MiB 下载途中约 60 次、
  pscp 上传途中 113 次 `sm2-sm3` 重协商，数据校验一致（Release 构建与下文的消毒器
  构建各测一遍）；默认的 1G 阈值下，1.1 GB 下载在阈值处重协商 1 次，数据一致；
- openEuler `ssh` ↔ PuTTY `uppity`（作为服务端）：SM2 主机密钥签名、服务端密钥协商、
  用户 SM2 签名验证，单连接内 28 次 `sm2-sm3` 重协商；
- Pageant 代签、PuTTY 格式导出被 openEuler `ssh-keygen` 接受；
- 带 AddressSanitizer + UndefinedBehaviorSanitizer 构建的 `testcrypt`、`plink`、`pscp`、
  `uppity`：单元测试和上述会话都没有报告；
- 没有做的：模糊测试、第三方密码学评审、真实 Windows 上的运行。

测试时注意：PuTTY 自带的测试服务器 `uppity` 作为服务端有几个与国密无关的问题，未改动的
PuTTY 0.85 用标准算法（Curve25519 + AES-256-CTR）就能复现，本分支上的出现频率与它
相近：

- 客户端下载过程中重协商时会挂住（重协商间隔设为 128 KiB 时必现）；
- 大文件下载偶发停滞（64 MiB 下载约 2–5%）；
- 命令输出完后偶发上报退出状态 127（实测 9%–15%；`unix/pty.c` 的 `pty_exitcode()`
  在子进程已结束但退出类型尚未判定时返回 127）。

同样的测试对 OpenSSH 都正常（含对 openEuler sshd 连续 30 次 64 MiB 国密下载，数据与
退出状态全部正确），所以涉及下载方向的测试要对着真实 sshd 做，uppity 的退出状态也
不能作为判据。

## 5. 已知限制与注意事项

1. **openEuler sshd 的 sm2-sm3 重协商缺陷（服务端 bug）**。openEuler 24.03-LTS 自带的
   `sshd` 在认证完成后无法完成 `sm2-sm3` 的密钥重协商：客户端发起 rekey 时服务端
   记录 `kex_input_kexinit: unknown kex type 10` 并断开连接。原因是 SMx 补丁只在
   `do_ssh2_kex()` 中注册了 `KEX_SM2_SM3` 的处理函数，而特权分离的 monitor 进程在
   认证后重建 `struct kex`（`kex_from_blob()`）并在 `monitor_apply_keystate()` 里
   重新注册处理函数时漏掉了它。用 openEuler 完整补丁栈复现并验证了修复：只需在
   `monitor.c` 的 `monitor_apply_keystate()` 中加一行
   `kex->kex[KEX_SM2_SM3] = kex_gen_server;`，补丁见
   [`contrib/openeuler-sshd-sm2-rekey-fix.patch`](contrib/openeuler-sshd-sm2-rekey-fix.patch)。
   在服务器打补丁之前的规避办法：
   - 把 PuTTY 的 *Max minutes before rekey* / *Max data before rekey* 调大到覆盖整个
     会话（会话文件中的 `RekeyTime` / `RekeyBytes`），例如 `RekeyTime=0`（仅按数据量
     重协商）并保持默认 1G 上限——注意会话超过 1 GB 数据时仍会触发；
   - 或把 `SM2 key exchange (GM)` 在密钥交换列表里拖到其他算法之下，仅使用
     `sm4-ctr` / `hmac-sm3` / SM2 主机密钥（重协商改走标准密钥交换即可正常）。
   openEuler 的 `ssh` 客户端不受影响（处理函数在同一进程内注册）。
2. **SM4 的 S 盒查表不是常数时间**（OpenSSL 3.0 的通用实现同样查表）；SM3、SM2 的实现
   使用 PuTTY 原有的常数时间大数运算。
3. Windows 版本只做了交叉编译验证，未在真实 Windows 上运行图形界面。
4. 只支持 PuTTY 自己的 PPK 格式和 OpenSSH 私钥格式：OpenSSL / 铜锁生成的 PEM
   （`EC PRIVATE KEY`、PKCS#8 `PRIVATE KEY`）格式的 SM2 私钥不能直接导入，需要先用
   openEuler 的 `ssh-keygen` 转成 OpenSSH 格式。
5. 性能：密码原语都是直译标准的可移植 C 实现，没有针对 SM 算法的硬件加速。单项实测
   （Release 构建，x86-64；测试机与其他任务共用，绝对数值有两成上下的波动，同一轮内
   与常规算法的倍数关系是稳定的）：

   | 原语 | 本实现 | 同一构建中的常规算法 | 相差 |
   |---|---|---|---|
   | SM4-CTR | 73–90 MB/s | AES-256-CTR（AES-NI）3.2–3.6 GB/s | 约 45 倍 |
   | SM3 | 107–155 MB/s | SHA-256（SHA-NI）1.4–1.8 GB/s | 约 12 倍 |
   | HMAC-SM3 | 103–155 MB/s | HMAC-SHA-256 0.9–1.7 GB/s | 约 10 倍 |
   | SM2 签名 / 验签 | 1.7–2.4 ms / 3.1–4.5 ms | P-256 1.6–2.4 ms / 3.1–5.3 ms（同一套大数运算） | 相当 |
   | `sm2-sm3` 每端 | 生成密钥对 3.1–4.0 ms + 协商 5.1–6.8 ms | ECDH P-256 3.1–4.2 ms + 1.6–2.3 ms | 协商约 3 倍 |

   同一台机器上的参照：OpenSSL 3.0.13 的 SM4-CTR 约 109 MB/s、SM3 约 200 MB/s；
   GmSSL 3.2.0 的通用（纯 C）构建 SM4-CTR 约 136–146 MB/s、SM3 约 200 MB/s、
   HMAC-SM3 约 227–258 MB/s，而开启它的 AVX2 / AES-NI 实现后 SM4-CTR 只有 86–98 MB/s、
   SSE 的 SM3 约 145 MB/s。

   整体吞吐分三种情况（均为 128 MiB 下载到 `/dev/null`，同一台机器）：

   | 场景 | 国密套件 | 标准套件 |
   |---|---|---|
   | plink → openEuler sshd（`-A`） | 36–39 MB/s | 165–192 MB/s |
   | plink / pscp → OpenSSH，默认设置 | 约 6 MB/s | 约 6.5 MB/s |
   | plink ↔ uppity（本机回环） | 19–37 MB/s | 69–134 MB/s |

   标准套件指 NTRU Prime / Curve25519 混合密钥交换 + AES-256-CTR + hmac-sha2-256。
   第一行是国密实现自身的水平：约 300 Mbps，瓶颈是客户端的 SM4-CTR，其次是 SM3；
   SM2 的开销与 P-256 相当，只在建立连接和重协商时付出，不影响传输吞吐。

   第二行是 PuTTY 上游的问题，与国密无关：命令行工具（plink、pscp、psftp）默认使用
   "simple mode"，通告 2 GB 的通道窗口，OpenSSH 服务器为此在每次读数据时都要整理
   一个很大的缓冲区（`sshbuf_maybe_pack()`），CPU 花在内存搬移上，未改动的 PuTTY
   0.85 也一样慢。plink 加 `-A`（请求 agent 转发会关闭 simple mode）可以避开，所以
   第一行是用 `-A` 测的；pscp 没有这样的开关。在未改动的上游代码里把
   `ssh.h` 的 `OUR_V2_BIGWIN` 从 2 GB 改成 1 MiB / 4 MiB / 16 MiB，plink 对同一台
   OpenSSH 的下载速度从 6.4 MB/s 变为 202 / 125 / 27 MB/s（只在本机回环上验证，
   固定的小窗口在高带宽时延积的线路上是否吃亏没有测）。

## 6. 代码结构

| 文件 | 内容 |
|---|---|
| `crypto/sm3.c` | SM3 杂凑（`ssh_hashalg ssh_sm3`） |
| `crypto/sm4.c` | SM4 分组密码与 CTR 模式（`ssh_cipheralg ssh_sm4_ctr`） |
| `crypto/hmac.c` | 新增 `ssh_hmac_sm3` |
| `crypto/ecc-sm2.c` | SM2 曲线、签名/验签、密钥类型 `ssh_sm2`、密钥协商与 KEX（`ssh_kex_sm2_sm3`） |
| `keygen/sm2.c` | `puttygen -t sm2` 的密钥生成 |
| `ssh/transport2.c`, `ssh.h`, `putty.h`, `settings.c`, `config.c`, `sshpubk.c`, `cmdgen.c`, `windows/puttygen.c` | 接入协商表、配置枚举与界面、puttygen |
| `test/cryptsuite.py`, `test/testcrypt*.h/.c` | 单元测试与 testcrypt 钩子 |
| `doc/config.but`, `doc/man-puttygen.but` | 用户文档 |
