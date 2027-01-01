# 甲子莲 JZL-512 × 烛 ZHU-512

**简体中文** | [English](README.en.md)

**Status: experimental research prototypes · not peer-reviewed · no security claims · v1.1.0**

两套自研的 ARX 海绵（sponge / duplex）密码套件——**甲子莲 JZL-512** 与 **烛 ZHU-512**——附完整规范、Python 与 Java 参考实现、已知答案测试（KAT）和可复现的设计者自分析。这个仓库的目的是**公开征求意见与测试**，不是提供一个可部署的加密产品。

---

## ⚠️ 先读：状态与使用边界

- **实验性研究代码，未经同行评审，也未经独立密码分析。** 仓库里的分析报告是设计者/同一助手做的自分析，不是第三方审查。
- **不提供任何安全保证，不要用于保护真实数据、生产系统或任何需要机密性/完整性的场景。**
- 需要真实安全性时，请使用经过长期公开审查的标准算法（如 AES-GCM、ChaCha20-Poly1305、SHA-2/SHA-3 家族）。
- 两个算法都**不是 nonce-misuse resistant**：同一密钥下重复使用 nonce 会立即破坏机密性（PoC 见 `cryptanalysis/` 与测试）。
- 两个算法的参考实现（Python/Java）面向正确性与可读性；Python 版不是常数时间实现，Java 版也不声称抗侧信道。
- **`JZL-512` 开发期曾发现并修复一个真实的不变子空间缺陷**（初版 4 步瓣合导致“奇数位字恒为零”）。正式版 v1.0 加入第 5 步“回锋”并保留回归测试；详见 `jiazi-lotus/SPEC.md` 第 5.6 节。这个历史本身就是“新算法必须公开分析”的理由。

---

## 两个套件

| 套件 | 设计特征 | 核心文件 |
|---|---|---|
| **甲子莲 JZL-512** | 60 轮 ARX 置换：**天干**决定两套旋转量、**地支**决定奇数乘法常量、**六十甲子**给出 60 个轮标签与轮常量；**莲花八瓣**决定状态布局与“内外合瓣 → 环移 → 毗邻合瓣”的轮结构 | [`jiazi-lotus/SPEC.md`](jiazi-lotus/SPEC.md) |
| **烛 ZHU-512** | 16 轮 ARX-Feistel 置换；轮函数由 6 次“火花步”（加、旋转、异或 + 奇数常量乘法）组成；简洁的对照设计 | [`zhu-512/SPEC.md`](zhu-512/SPEC.md) |

共同参数：

- 状态 512 位（8 × 64 位字），速率 256 位，容量 256 位，每块 32 字节；填充 `10*`；字节序小端。
- AEAD：key 256 位、nonce 128 位、tag 128 位；密文长度 = 明文长度 + 16 字节。
- 哈希 256 位；XOF 任意长度。
- 可选密钥承诺包装（v1.1）：`ct || tag || kc`，`kc` 为 32 字节 HMAC-SHA-256 承诺值（JZL 域标签 `JZL-512-KC-*`，ZHU 域标签 `ZHU-512-KC-*`）。
- 数值常量由 SHA-256 域标签派生（Nothing-up-my-sleeve），不依赖占卜或随机起数；文化母题只决定结构与参数调度，**不提供安全性**。

JZL-512 v1.1 的 `permute()`/`invert()` 与 ZHU-512 v1.1 的 `permute()` 都做过数学等价的优化，**v1.0/v1.1 的线格式与 KAT 保持不变**。

---

## 已验证的部分（正确性 / 一致性）

- **JZL-512 Python**：`test_jzl.py` 共 **40 项测试**全部通过（干支调度、瓣合步可逆、正反轮互逆、零模式/不变子空间回归、KAT、边界长度往返、篡改拒绝、可选 KC 包装）。
- **ZHU-512 Python**：`test_zhu.py` 共 **33 项测试**全部通过（置换逆、KAT、边界长度往返、篡改拒绝、KC 包装）。
- **Java JZL-512**（JDK 17+，已在 JDK 25 的 `javac --release 17` 编译）：`Main` 自检通过；`crosscheck.py` 通过 **42 项检查**与 Python 的 `kat.json` 逐位一致（置换 5×2、AEAD 8×2、AEAD-KC 4×2、哈希 5、XOF 3）。
- **KAT 生成可复现**：CI 会重新运行 `make_kat.py` 并检查 `kat.json` 无差异。
- **设计者自分析可复现**：`cryptanalysis/redteam.py`（约 8 秒）覆盖轮调度、字级扩散、差分抽样、单比特线性扫描、8 位立方和、nonce 复用 PoC；未在测试的统计族中发现完整轮的可用区分器，但样本量有限、不是安全性证明。

指标（仅作量级参考，见各自 README）：

| 实现 | AEAD 加密 | AEAD 解密 | 哈希 | 置换 |
|---|---|---|---|---|
| JZL Python v1.1 | ≈0.12–0.14 MiB/s | ≈0.12–0.14 MiB/s | ≈0.14 MiB/s | ≈243–246 µs/次 |
| ZHU Python v1.1 | ≈0.37–0.44 MiB/s | ≈0.37–0.44 MiB/s | ≈0.43–0.46 MiB/s | ≈69–81 µs/次 |
| JZL Java（优化后，JBR 25，单线程，1 MiB） | ≈55.0–57.6 MiB/s | ≈56.6–58.7 MiB/s | ≈58.9–61.9 MiB/s | ≈0.54 µs/次 |

---

## 快速开始

需要 Python **3.10+**（已在 Python 3.14 上测试），Java 需要 **JDK 17+**。

### Python

```bash
# 甲子莲 JZL-512
cd jiazi-lotus
python test_jzl.py                  # 40 项测试，含全部 KAT
python make_kat.py                  # 由参考实现重新生成 kat.json
python jzl.py selftest              # 快速冒烟
python test_jzl.py --avalanche      # 雪崩/比特依赖统计
python test_jzl.py --bench          # 性能基准

# 烛 ZHU-512
cd ../zhu-512
python test_zhu.py                  # 33 项测试
python make_kat.py
python zhu.py selftest
python test_zhu.py --avalanche
```

最小用法：

```python
import jzl
ct_tag = jzl.aead_encrypt(key, nonce, b"hello", b"ad")   # bytes: ct || tag(16)
pt = jzl.aead_decrypt(key, nonce, ct_tag, b"ad")          # 失败抛 jzl.AuthenticationError
blob = jzl.aead_encrypt_kc(key, nonce, b"hello", b"ad")   # v1.1 可选：ct || tag || kc(32)
```

```python
import zhu
ct_tag = zhu.aead_encrypt(key, nonce, b"hello", b"ad")
pt = zhu.aead_decrypt(key, nonce, ct_tag, b"ad")
```

空消息 KAT（key=0³²、nonce=0¹⁶、AD=空、明文=空）：

- JZL-512：`ct||tag = 7e7dc20db814a6e3ef1c240623197a1c`
- ZHU-512：`ct||tag = 4fc708c388bd39d5ce33bc276536ada9`

### Java（JZL-512）

```bash
cd jiazi-lotus/java
javac --release 17 -encoding UTF-8 -d out Jzl512.java Main.java Bench.java
java -cp out Main                 # 自检：JZL-512 Java selftest OK (v1.1.0)
java -cp out Jzl512 aead-enc <keyHex> <nonceHex> <adHex> <ptHex>
java -cp out Bench 1048576 5      # 可选：性能基准
python crosscheck.py --cp out --kat ../kat.json   # 可选：与 Python KAT 交叉验证
```

也可以直接用 IntelliJ IDEA 打开 `jiazi-lotus/java`，配置 JDK 17+，运行 `Main.java`。详见 [`jiazi-lotus/java/README.md`](jiazi-lotus/java/README.md)。

### 本地网页测试台（可选）

```bash
cd webtest
python server.py --port 8765 --bind 127.0.0.1
# 浏览器打开 http://127.0.0.1:8765
```

页面只监听 127.0.0.1，支持 ZHU/JZL 的 AEAD 加解密、哈希、XOF、置换、可选 KC 包装输入（通过 CLI 也可测），供本地演示用。

---

## 仓库结构

```
.
├─ README.md / README.en.md              中文 / 英文顶层说明
├─ LICENSE                               MIT
├─ SECURITY.md / SECURITY.en.md          安全声明与报告方式（中/英）
├─ CONTRIBUTING.md / CONTRIBUTING.en.md  测试、版本与 PR 规则（中/英）
├─ CRYPTANALYSIS.md / CRYPTANALYSIS.en.md  希望被攻击/研究的开放问题（中/英）
├─ .github/workflows/                    CI：Python 测试、Java 编译+交叉验证、自分析复现
├─ jiazi-lotus/
│  ├─ SPEC.md                甲子莲 JZL-512 规范 v1.1
│  ├─ jzl.py                 Python 参考实现 v1.1
│  ├─ test_jzl.py            40 项测试 + 雪崩/基准
│  ├─ make_kat.py / kat.json KAT 生成器与 25 条已知答案向量
│  ├─ verify_spec.py         核对规范中的向量与常量
│  ├─ avalanche.json         雪崩统计原始结果
│  └─ java/
│     ├─ Jzl512.java         Java 参考实现（优化版）
│     ├─ Main.java           IDEA 入口：无参数运行自检
│     ├─ Bench.java          单线程基准
│     ├─ crosscheck.py       与 Python kat.json 的 42 项交叉验证
│     └─ README.md
├─ zhu-512/
│  ├─ SPEC.md                烛 ZHU-512 规范 v1.1
│  ├─ zhu.py                 Python 参考实现 v1.1
│  ├─ test_zhu.py            33 项测试
│  ├─ make_kat.py / kat.json 25 条 KAT
│  ├─ verify_spec.py
│  └─ avalanche.json
├─ cryptanalysis/
│  ├─ REPORT.md              设计者对抗性自分析报告（非独立审查）
│  ├─ redteam.py             六类可复现实验
│  ├─ results.json           原始结果
│  ├─ cube_followup.py       立方离群点加样复核
│  └─ followup.json
└─ webtest/                  本地网页测试台（可选）
```

---

## 设计摘要（给第一次读的人）

### 甲子莲 JZL-512

- 状态视为八瓣：外瓣 `x0..x3`（速率）、内瓣 `x4..x7`（容量）。
- 每轮 `t = 0..59` 对应六十甲子（`甲子、乙丑、…、癸亥`）：
  - 天干 `s = t mod 10` 选两套旋转量 `ROTA[s]`、`ROTB[s]`；
  - 地支 `b = t mod 12` 选奇数乘法常量 `KMUL[b]`；
  - 轮常量 `RC[t]` 异或进 `x0`；
  - 内外合瓣 (0,4)(1,5)(2,6)(3,7) → 环移一格 → 毗邻合瓣 (0,1)(2,3)(4,5)(6,7)。
- 两字瓣合步 `petal_fold(a,b,r,k)`：`a+=b; b=ROTL(b^a,r); b*=k; a+=b; b^=ROTL(a,64-r)`。最后一步“回锋”是消除不变子空间的关键，逆运算显式给出。
- 完整规范（含全部常量、逆轮、模式、历史缺陷记录）：[`jiazi-lotus/SPEC.md`](jiazi-lotus/SPEC.md)。

### 烛 ZHU-512

- 16 轮 Feistel（左右各 4 字）；轮函数 F 对右半 4 字做 6 次“火花步”（加、旋转、异或、奇数常量乘法、字循环）。
- 规范：[`zhu-512/SPEC.md`](zhu-512/SPEC.md)。

---

## 自分析报告（重要：非独立）

[`cryptanalysis/REPORT.md`](cryptanalysis/REPORT.md) 记录了设计者执行的对抗性自分析：

- 轮调度：JZL 60 轮标签/常量唯一、最小周期 60；ZHU 16 轮描述唯一、最小周期 16。
- 字级扩散：2 轮后两者单个非零字的支持都铺满 8 字；255 个字支持模式 × 4 个随机状态，未见零输出字。
- 完整轮差分抽样（3 种输入差 × 128 个基）、单比特线性扫描（512×512 对，M=2048）、8 位立方和均未显示明显的完整轮区分器。
- nonce 复用 PoC 立即破坏机密性（两者皆然）。
- 已排除的小样本噪声（立方实验加样复核）记录在 `cube_followup.py` / `followup.json`。

**局限：** 这是同一设计者的自分析；样本量有限；没有 MILP/SAT 最优迹搜索、division property、代数/不变子空间形式化证明、相关密钥/滑动/旋转分析或密钥恢复。详见报告第 4 节。

---

## 贡献、测试与报告问题

- 欢迎提交实现错误、KAT 不一致、跨语言互操作问题，以及密码分析结果。
- 想尝试攻击本设计，请先看 [`CRYPTANALYSIS.md`](CRYPTANALYSIS.md) 的开放问题清单。
- 报告方式与范围见 [`SECURITY.md`](SECURITY.md)；提交规则见 [`CONTRIBUTING.md`](CONTRIBUTING.md)。
- **改动轮数、常量、`petal_fold` 步序、填充或模式线格式 = 新版本**：必须更新规范、重新生成 KAT 并说明原因；不要以“优化”为名悄悄改动算法。
- CI 验证的是正确性、一致性与可复现性，不是安全性。

---

## License

MIT，见 [`LICENSE`](LICENSE)。代码与文档均按“现状”提供，不附带任何担保。文化母题（天干地支、莲花）仅作为设计灵感，不构成任何安全性依据。
