# Contributing

**简体中文** | [English](CONTRIBUTING.en.md)

欢迎提交实现修复、测试、文档、KAT 与密码分析结果。请先阅读 `README.md` 的状态声明与 `SECURITY.md`。

## 开发环境

- Python **3.10+**（仅标准库；已在 3.14 测试）
- Java **17+**（仅 JDK 标准库；已在 JDK 25 以 `--release 17` 测试）
- 无需安装任何第三方依赖。

## 运行测试

```bash
# Python：JZL-512
cd jiazi-lotus
python make_kat.py && git diff --exit-code -- kat.json
python test_jzl.py
python verify_spec.py

# Python：ZHU-512
cd ../zhu-512
python make_kat.py && git diff --exit-code -- kat.json
python test_zhu.py
python verify_spec.py

# Java：JZL-512
cd ../jiazi-lotus/java
javac --release 17 -encoding UTF-8 -d out Jzl512.java Main.java Bench.java
java -cp out Main
python crosscheck.py --cp out --kat ../kat.json

# 设计者自分析（约 8 秒）
cd ../../cryptanalysis
python redteam.py --out results_ci.json
```

CI 会执行上述核心步骤（`.github/workflows/tests.yml`）。

## 版本与算法变更规则

**任何对算法的以下改动都视为新版本，不能以“优化”为名直接提交：**

- 轮数、轮常量、旋转量、乘法常量、`petal_fold` / `spark` 的步序或运算；
- 状态宽度、速率/容量、填充、域分离 IV、模式线格式；
- 标签长度、承诺值长度或 KC 包装的域标签。

这类改动必须：

1. 在 `SPEC.md` 中完整说明并给出理由；
2. 提升版本号（语义化：破坏线格式/安全论证的改动升 minor 或 major）；
3. 重新生成并提交 `kat.json`（`make_kat.py`），更新 `verify_spec.py` 的期望值（如有引用）；
4. 在 `test_*.py` 中增加相应测试（旧向量若线格式不再兼容，应明确标注为旧版并保留说明）；
5. 在 PR 描述里写清楚改动前/后的安全或性能理由。**不要悄悄改常量。**

纯工程优化（不改变输出）也要证明等价：保留一份参考写法并在测试中逐位比对。

## 添加新测试/KAT

- KAT 由 `make_kat.py` 生成，不要手工编辑 `kat.json`。
- 新增向量时同步更新 `SPEC.md` 中的“测试向量（节选）”，并在 `verify_spec.py` 中加入引用校验。
- 报告密码分析结果时：放到 `cryptanalysis/`，附可复现脚本与原始 JSON；明确区分“设计者自分析”和“独立分析”。不要用统计通过代替安全证明。

## 代码风格

- Python：仅标准库；函数命名与现有 `jzl.py` / `zhu.py` 保持一致；不引入网络或第三方依赖。
- Java：仅 JDK 标准库（含 `javax.crypto.Mac`）；约定 `long` 补码溢出 = 模 2^64 运算；循环移位用 `Long.rotateLeft/Right`；不要硬编码个人路径（Java 位置请用 `JAVA_HOME` 或 `PATH`）。
- 文档：中文为主；术语首次出现时给出中英文与位宽/单位。规范与实现必须一致。

## PR 检查清单

- [ ] `python test_jzl.py` / `python test_zhu.py` 通过（按改动范围）
- [ ] `python make_kat.py` 后 `git diff --exit-code -- kat.json` 通过（或已提交新的 KAT 并说明版本）
- [ ] Java 有改动时：`javac --release 17 ...`、`java -cp out Main`、`python crosscheck.py` 通过
- [ ] 若改变算法/线格式：已升版本号、更新 SPEC、旧版影响说明清楚
- [ ] 未提交密钥、个人路径、构建产物（`out/`、`__pycache__/`、`.idea/`）
- [ ] PR 描述中说明测试范围与已知局限

## 行为准则

- 对事不对人；欢迎反例和负面结果。
- 不夸大安全性；不使用“不可破解”“军用级”等无依据宣传语。
- 不提交用于攻击他人系统或处理真实敏感数据的内容。

提交贡献即表示你同意以 MIT License 发布你的代码与文档贡献（除非另有明确说明）。
