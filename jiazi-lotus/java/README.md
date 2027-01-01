# 甲子莲 JZL-512 v1.1 · Java 参考实现

纯 JDK 标准库，无第三方依赖；需要 **JDK 17+**（已在 JDK 25 的 `javac` 上以 `--release 17` 编译通过；JDK 21/25/27 均可）。

## 文件

| 文件 | 说明 |
|---|---|
| `Jzl512.java` | Java 参考实现：置换/逆置换、AEAD、哈希、XOF、可选密钥承诺包装、CLI、自检 |
| `Main.java` | 入口类：无参数时执行 JZL 自检，有参数时转发给 `Jzl512` CLI |
| `Bench.java` | 单线程性能基准（1 MiB 消息、AEAD 加解密、哈希、置换） |
| `crosscheck.py` | 用 Python 版 `../kat.json` 通过 Java CLI 逐条比对（42 项检查） |
| `README.md` | 本文件 |

## 在 IntelliJ IDEA 里运行

1. 用 IDEA 打开 `jiazi-lotus/java` 目录（File → Open），或把其中 `.java` 文件放进已有 Java 项目的 `src`。
2. `File → Project Structure → Project`：配置 JDK 17 或更高。
   - 若没有可用 JDK：`Add SDK → Download JDK…`，Version 选 21，Vendor 选 Eclipse Temurin 或 Microsoft OpenJDK；也可使用已安装的本地 JDK。
3. 若 `src`/`java` 目录未被识别为源码根：右键该目录 → `Mark Directory as → Sources Root`。
4. 打开 `Main.java`，点 `main` 方法旁的绿色运行箭头（或右上角 Run）。
5. 控制台应输出：

```
JZL-512 Java selftest OK (v1.1.0)
```

如果 `Project SDK` 未定义或指向一个不存在/未下载成功的 JDK，`java.*` 导入会全部标红——这时不是代码问题，重新在 Project Structure 里指定一个真实存在的 JDK 17+ 即可。

## 命令行（可选）

在本目录下：

```bash
# 编译
javac --release 17 -encoding UTF-8 -d out Jzl512.java Main.java Bench.java

# 自检
java -cp out Main
# 或： java -cp out Jzl512 selftest

# AEAD 加密/解密（输出/输入均为十六进制；AD 可为空串）
java -cp out Jzl512 aead-enc <keyHex> <nonceHex> <adHex> <ptHex>
java -cp out Jzl512 aead-dec <keyHex> <nonceHex> <adHex> <ctTagHex>

# 可选密钥承诺包装（v1.1）
java -cp out Jzl512 kc-enc <keyHex> <nonceHex> <adHex> <ptHex>
java -cp out Jzl512 kc-dec <keyHex> <nonceHex> <adHex> <ctTagKcHex>

# 哈希、XOF、置换
java -cp out Jzl512 hash <msgHex>
java -cp out Jzl512 xof <msgHex> <outlen>
java -cp out Jzl512 perm <stateHex64Bytes>
java -cp out Jzl512 perm-inv <stateHex64Bytes>
```

例（空消息 KAT，全零 key/nonce、空 AD、空明文）：

```bash
java -cp out Jzl512 aead-enc 0000000000000000000000000000000000000000000000000000000000000000 00000000000000000000000000000000 "" ""
# 输出：7e7dc20db814a6e3ef1c240623197a1c

java -cp out Jzl512 kc-enc 0000000000000000000000000000000000000000000000000000000000000000 00000000000000000000000000000000 "" ""
# 输出：7e7dc20db814a6e3ef1c240623197a1c1ae3881740544140c0b4ccc74e7f802a70b242ca403b1d392d2c63a6dfcd35b1
```

## 已验证

- `javac --release 17`（JDK 25）编译通过；JDK 27 也可编译。
- `selftest` 通过：空消息 AEAD、短 ASCII 消息 AEAD、加解密往返、篡改拒绝、哈希空/`abc`、XOF 空消息 3 字节、`P(0)` 与逆置换、`KMUL×KINV=1`、AEAD-KC 空消息。
- `python crosscheck.py --cp out --kat ../kat.json` 通过：与 Python 参考实现 `kat.json` 完全一致，共 **42 项检查**：
  - 置换 KAT 5 条：正向 + 逆向 = 10；
  - AEAD KAT 8 条：加密 + 解密 = 16；
  - AEAD-KC KAT 4 条：加密 + 解密 = 8；
  - 哈希 KAT 5 条；
  - XOF KAT 3 条。
- `crosscheck.py` 默认从 `JAVA_HOME` 或 `PATH` 找 `java`；也可用 `--java` 指定。

## Java 侧性能优化与基准

在保持与 v1.1 KAT 逐位一致的前提下，Java 参考实现做了纯性能优化：

- `permuteInPlace`：原地置换，AEAD/HASH/XOF 热路径不再每处理一块就分配新的 `long[8]`；
- 预计算逐轮调度 `RA_R/RB_R/K_R`，展开 8 对瓣合，用直接赋值完成环移；
- AEAD/哈希/XOF 去掉整段 `pad10*` 复制：完整块直接读写输入输出，只有最后一块用 32 字节临时缓冲；
- 标签比较仍用 `MessageDigest.isEqual`。
- 算法、线格式与 KAT 完全不变。

单线程基准（`Bench.java`，1 MiB，5 次，JDK 25，两次运行取区间；随机器负载波动，仅作量级参考）：

| 操作 | 优化前 | 优化后 |
|---|---|---|
| AEAD 加密 | 43.0 MiB/s | **55.0–57.6 MiB/s** |
| AEAD 解密 | 46.5 MiB/s | **56.6–58.7 MiB/s** |
| `hash256` | 43.8 MiB/s | **58.9–61.9 MiB/s** |
| 置换 `permute` | 0.75 µs/次 | **0.54 µs/次** |

```bash
java -cp out Bench 1048576 5
```

## 实现要点（Java 与 Python 的差异）

- Java 的 `long` 是有符号 64 位补码，但加法、减法、乘法的溢出**正好**等价于模 2^64 运算；常量用十六进制字面量（可超过 `Long.MAX_VALUE`），位模式与 Python 的无符号常量相同。
- 循环左/右移使用 `Long.rotateLeft` / `Long.rotateRight`，不要用 `>>`（有符号移位会带入符号位）。
- 常量不是在源码里硬编码，而是像规范那样用 SHA-256 域标签在 `static` 初始化块里派生；乘法逆元用 Newton 迭代（`inverseOdd`）计算。这样 Java 版也独立验证了常量派生规则。
- 标签比较用 `MessageDigest.isEqual`（对等长数组做常数时间比较）。
- 只用 `java.*` 与 `javax.crypto.Mac`（HmacSHA256，JDK 标准）；没有外部依赖。

## 注意

甲子莲 JZL-512 是自研研究型算法，**没有经过独立密码分析**，请勿用于保护真实数据。这里的 Java 实现只是与 Python 参考实现等价的参考代码，不是抗侧信道的生产实现。
