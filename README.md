# secgraph

**一句话：把 N 个安全扫描器的告警合成一张能追溯到原始证据的图——同一处被多个工具同时报出，才是真问题。**

[![CI](https://github.com/xuange-hu/secgraph/actions/workflows/ci.yml/badge.svg)](https://github.com/xuange-hu/secgraph/actions/workflows/ci.yml)
![tests-23 passing](https://img.shields.io/badge/tests-24-brightgreen)
![zero dependencies](https://img.shields.io/badge/dependencies-0-blue)

零依赖 · 标准库实现 · SARIF 2.1.0 输入 · text / JSON / DOT / 自包含 HTML 四种输出。

## 为什么存在

每个扫描器都只看见自己的那一块。tfguard 说 `main.tf:12` 硬编码了密码，
secretsweep 说同一行有 AWS 密钥——这是**一个**问题被报了两次，不是两个工单。
反过来，tfguard 说"密码定义在 variables.tf"，而 secretsweep 在 variables.tf 里
发现了真凭据——这条跨文件链路，**没有一个扫描器单独看得见**。

商业 ASPM（Wiz / Cogent）卖的正是这个能力，但需要云 agent、商业授权和重型部署。
secgraph 在本地、在 CI 里、零依赖地做同一件事，而且每条结论都能点回原始 SARIF 文件和规则号。

## 三步跑通

```bash
pip install .
secgraph demo --dir demo-out --format html --output graph.html
# 浏览器打开 graph.html：◆ = 两个以上工具互证的节点
```

无需安装也能跑：`PYTHONPATH=src python -m secgraph demo --format text`。

真实扫描结果合并：

```bash
tfguard scan ./infra --format sarif --output tfguard.sarif --fail-on none
secretsweep scan ./infra --format sarif --output secrets.sarif --fail-on none
secgraph merge tfguard.sarif secrets.sarif --format html --output graph.html
```

## 三种关联机制

1. **同址互证（corroboration）**：不同工具在同一 `file:line`、同一类别报出 →
   合并成一个 `corroborated` 节点，画成双八边形。同一工具报两次**不会**升级——
   那只是噪音，会写进 notes 明确说明。
2. **证据链（evidence link）**：某条告警的 message/evidence 提到了另一个节点的文件名
   → 连一条有向边。这就是跨文件攻击链的来源。
3. **类别归一（category）**：`SS001_SECRET`、`TFG001`、`SHD071` 归一到
   secret / transport / iac 等少数几类，跨工具才能比较。

## 输出格式

| 格式 | 用途 |
|---|---|
| `text` | 终端速览，人读 |
| `json` | CI / 二次处理，带 `suppressed` 计数 |
| `dot` | Graphviz 渲染图片 |
| `html` | 自包含单文件，内联 SVG，无 JS 库、无网络资源 |

四种格式共用同一个 `Graph.select()` 选择函数——同一命令同一输入绝不会在两个格式里给出不同结论。

## 门禁与可见性

```bash
secgraph merge *.sarif --fail-on high     # 有 high 及以上节点则 exit 1
secgraph merge *.sarif --only-corroborated  # 只看互证节点
secgraph merge *.sarif --min-severity critical
```

- 解析失败的 SARIF 文件**不会**被静默跳过：进入 `errors`，并在 text/JSON/HTML 里显示。
- 当所有输入的 SARIF 都无法读取 / 解析时，stderr 打印每条错误并退出 `2`（不会输出一张空图当成功）。
- 被阈值过滤掉的节点数写入 `suppressed` 字段。
- 所有抑制决策写进 `notes`，在每个出口可见。"静默即失败"是设计身份。

## 证据式设计

每个节点保留构成它的**每一条**原始 finding：工具名、规则号、文件路径、行号、
原始 message、原始 snippet（如果 SARIF 带了）。图上看到的每个结论都能追回去复核——
一个不能复核的图，和不能复核的扫描器一样，早晚会被关掉。

## 测试

```bash
PYTHONPATH=src python -m pytest -q -o addopts=
```

## License

MIT · xuange-hu
