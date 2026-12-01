# LunaShield

[![mooncakes](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fmooncakes.io%2Fapi%2Fv0%2Fmodules%2Friantr%2FLunaShield&query=%24.version&label=mooncakes&prefix=v)](https://mooncakes.io/docs/riantr/LunaShield)
[![license](https://img.shields.io/github/license/riantr/LunaShield)](LICENSE)

用 MoonBit 写的**多语言静态应用安全测试（SAST）QA 工具**。它是一个**扫描器**，
不是一份规则清单：tree-sitter 解析器、查询引擎、污点分析、报告生成全部随包发布，
84 条规则以数据形式**内嵌在产物里**。拿到一个坐标就能扫，不用装依赖、不改被扫项目。

```mermaid
flowchart LR
  T["目标<br/>坐标 / 目录 / 内联源码"] --> D["文件发现<br/>语言路由"]
  D --> P["tree-sitter 解析<br/>13 种语言"]
  P --> Q["查询匹配<br/>84 条规则"]
  P --> C["C IR / CFG<br/>MCIL"]
  Q --> T2["污点分析<br/>taint.json"]
  C --> T2
  T2 --> S["评分与抑制<br/>sast-ignore"]
  S --> A["聚合与去重<br/>Fingerprint"]
  A --> R["报告<br/>console / json / junit / sarif / html / markdown"]
```

**一句话**：一个坐标进去，一份可进 CI 的报告出来，退出码告诉你该不该拦。

---

## Features

### 一个扫描器，不是一份规则

发布物是**模块本体**：解析器、查询引擎、污点引擎、报告器、以及内嵌的规则包。
注册表每个版本只服务一个产物，`moonx` 跑的就是它。规则是数据，随包走，
所以「装上就能扫」不需要用户再下载任何东西。

规则包是**生成物**：`scripts/gen_rulepack.py` 持有 84 条规则定义，生成
`rules.json`、`manifest.json` 和全部 84 个夹具目录。`manifest.json` 的 SHA-256
算在**精确字节**上，所以发布物里的规则和仓库里的规则可核对。

### 13 种语言，84 条规则

| 语言 | 规则数 | 语言 | 规则数 |
|---|---:|---|---:|
| C | 10 | Python | 10 |
| C++ | 10 | Java | 10 |
| JavaScript | 10 | JSON | 10 |
| TypeScript | 5 | MoonBit | 10 |
| TSX | 5 | C# | 1 |
| Go | 1 | Rust | 1 |
| PHP | 1 | — | — |

严重度分布（实测）：**high 60 / medium 21 / low 3**。
每条规则带 CWE 编号与 OWASP 映射，报告里一并输出。

### 四种后端都能用

模块声明 `supported_targets = "+native+wasm+js+wasm-gc"`，四端**实测**全部
`moon check` 0 error、`moon test` 全绿：

| 后端 | `moon check` | `moon test` | 能做什么 |
|---|---|---|---|
| `native` | 331 warnings / **0 errors** | **216 / 216** | 全部：目录扫描、`moon fetch`、报告落盘 |
| `wasm` | 331 warnings / **0 errors** | **216 / 216** | 全部：同上，产物即注册表发布的那个 |
| `js` | 11 warnings / **0 errors** | **162 / 162** | 只有 `--source` 内联源码 |
| `wasm-gc` | 11 warnings / **0 errors** | **161 / 161** | 只有 `--source` 内联源码 |

差异来自**上游**：`moonbitlang/core/async/fs` 与 `.../process` 只在 `native` 和
`wasm` 存在（工具链给每个文件声明的是 `["native", "wasm"]`）。所以扫描器被拆成
两层——纯分析核编译到所有后端，文件系统层只编译到有文件系统的两个：

```mermaid
flowchart TB
  subgraph PURE["纯分析核 · 四端全可用"]
    SC["scan.mbt<br/>解析 / 查询 / 污点 / 聚合"]
    CO["coord.mbt<br/>坐标与路径的判定"]
    EM["内嵌规则包<br/>rules_json / taint_json"]
  end
  subgraph FS["文件系统层 · 仅 native + wasm"]
    TR["tree.mbt<br/>发现 / 读取 / 缓存"]
    LB["langc_bridge.mbt<br/>C 预处理器进程"]
    CM["src/command/backend.mbt<br/>读写文件 / moon fetch"]
  end
  SC --> TR
  SC --> LB
  SC --> CM
  CO --> CM
  EM --> SC
```

`wasm-gc` 还有一个**上游**限制：`moonbitlang/core/async` 在 `native`/`js`/`wasm`
提供 `run_async_main`，**在 `wasm-gc` 没有**。所以 `wasm-gc` 走同步入口
`run_sync.mbt`——它照样能扫给定源码、打印报告，只是不能等待异步 I/O。

### 确定性

同一个输入，两次运行，**输出逐字节相同**。实测：同一目标连续扫两次，
`findings.json` 的 SHA-256 都是 `208C6686630A31E3FAF425182C77C63F248996B98E3A83DD0F6A1EA488A33B8F`。

做法是：排序键覆盖全部字段、无时间戳、路径统一相对 POSIX、分片哈希用
FNV-1a over UTF-8（跨平台一致）、规则包版本写进缓存键。

### 宿主谓词白名单

规则里的条件不是可执行代码。谓词是**固定集合**：8 种基础谓词 + 8 种
`*_ignore_case` 变体，共 16 种。规则作者只能选，不能写代码。

### 报告

六种格式，同一份分析：

| 格式 | 产物 | 说明 |
|---|---|---|
| `console` | 标准输出 | 人读，带 `file:line:col` |
| `json` | `findings.json` | 机读，含 fingerprint |
| `junit` | `junit.xml` | CI 测试报告 |
| `sarif` | `findings.sarif` | SARIF 2.1.0，带 `partialFingerprints` |
| `html` | `findings.html` | 单文件页面 |
| `markdown` | `findings.md` | **一份带 Mermaid 图的 Markdown 报告**：编号章节 + 表格 + 图 |

在下面 Example 的 `tests/fixtures` 树（252 个文件、85 条发现）上实测一次六格式并出的
产物大小：`findings.json` 28,101 B、`findings.sarif` 36,567 B、`findings.md` 20,640 B、
`junit.xml` 15,000 B、`findings.html` 10,251 B。

### Markdown 报告

`--format markdown` 产出**一份** Markdown 文件（`findings.md`），和 `riantr/LunaFlow`
的形状一样：编号章节讲事实，表格给数字，Mermaid 图给结构。它是**默认格式**的一部分，
而且**永远是文件**——图在终端里没有意义，所以没有 `--out` 时它落在当前目录，
标准输出只告诉你落在哪：

```sh
$ scan riantr/moonbit_markdown@0.1.4
LunaShield 0.2.2
files: 56 scanned, 17 skipped, 8 raw hits
findings: 2 (critical 0, high 2, medium 0, low 0, info 0)
...
report: ./findings.md
```

十个章节：获取与版本固定 / 摄入统计 / 漏斗 / 严重度分布 / 发现落在哪 / 发现明细 /
触发的规则 / 被跳过的文件 / 方法说明 / 复现命令。里面三张图：

```mermaid
flowchart LR
  classDef stage fill:#fff9c4,stroke:#f9a825
  classDef result fill:#c8e6c9,stroke:#1b5e20,stroke-width:2px
  f0["discovered 73"]:::stage --> f1["scanned 56"]:::stage --> f2["raw hits 8"]:::stage --> f3["findings 2"]:::result
```

```mermaid
pie title Findings by severity
  "high" : 2
```

```mermaid
flowchart LR
  classDef rule fill:#e1bee7,stroke:#4a148c
  classDef high fill:#ffcdd2,stroke:#b71c1c,stroke-width:2px
  r0["MB001"]:::rule --> n0["src/mdcli/io_native.mbt:134:13"]:::high
```

**发现文本是不可信输入**：片段里带 `|` 会撑破表格行，带 `<script>` 会在 Markdown
阅读器里变成活的 HTML。所以表格单元与 Mermaid 标签**各自**转义——这也是为什么
报告里从来不会出现未经转义的源码片段。

**路径是相对的**：扫描器自己解析出来的路径（坐标被取到工作目录下的绝对路径）在报告里
一律相对工作目录——同一棵树在两台机器上扫出来的报告必须逐字节相同，绝对路径会把它
钉死在某台机器上。不在工作目录下的路径保持原样：它没有「相对形式」可言。

### 门禁友好

- **退出码**：0 干净 / 1 命中 `--fail-on` 门禁 / 2 配置或规则错误 / 3 不可恢复错误
- **抑制**：`// sast-ignore`、`// sast-ignore-next-line`、`// sast-ignore: JS001,JS003`
- **分片**：`--shard i/n`（0 基，`0 <= i < n`）
- **增量**：`--incremental --cache-dir <dir>`；`--fast-cache` 信任 `(size, mtime)`
- **baseline**：`--baseline <report.json>` 只报新增，SARIF 里写 `baselineState`
- **容错**：语法错误产出 ParseWarning 不中断；二进制/超大/非法 UTF-8 文件分类跳过

### 污点分析

`--taint off|report|strict` 三档。`taint.json` 是**手写的**规范（格式版本 `1.0.0`，
与包版本 `0.2.2` 是两回事），声明每种语言的 source、sink 和传播规则。

---

## Install

### 用 `moonx` 扫一个 registry 模块（推荐）

```sh
moonx riantr/LunaShield@latest <author>/<module>@<version>
```

`moonx` 把**目标坐标**作为 argv[1] 交给程序；程序自己 `moon fetch`，源码落在
`./.repos/<author>/<module>/<version>/`，然后扫描。

```mermaid
sequenceDiagram
  participant U as 用户
  participant X as moonx
  participant S as LunaShield(wasm)
  participant M as moon
  U->>X: moonx riantr/LunaShield@latest riantr/target@0.1.0
  X->>S: 拉取并实例化 wasm 产物
  S->>M: moon fetch riantr/target@0.1.0
  M-->>S: .repos/riantr/target/0.1.0/
  S->>S: 发现 → 解析 → 查询 → 污点 → 聚合
  S-->>U: 报告 + 退出码
```

### 作为依赖装进自己的项目

```sh
moon add riantr/LunaShield@0.2.2
```

`moon.mod` 里会出现：

```toml
import {
  "riantr/LunaShield@0.2.2",
}
```

可执行的包是 `riantr/LunaShield/apps/scan`，根包是 `riantr/LunaShield`
（`moonx` 解析的就是根包）。`moon.pkg` 里的 import **不带版本号**——
版本是模块的事，包的事。

### 从源码目录直接跑

```sh
moon run apps/scan -- <target> [options]
```

---

## 目标解析：坐标还是路径

`moonx` 传进来的是**坐标**，本地用户给的是**路径**，两者必须分开。
判定分两步，**顺序有意义**：

```mermaid
flowchart TD
  A["目标字符串"] --> B{"cwd 下存在<br/>这个路径？"}
  B -- 是 --> P["按目录扫描<br/>原样使用"]
  B -- 否 --> C{"像坐标吗<br/>author/module@version"}
  C -- 否 --> P2["报错<br/>既不是目录也不是坐标"]
  C -- 是 --> D["moon fetch<br/>取到 .repos/…"]
  D --> E{"取到了？"}
  E -- 是 --> P
  E -- 否 --> F["报错<br/>cannot fetch …"]
```

**为什么先问文件系统**：相对路径 `w/src` 和坐标 `riantr/LunaShield` 在字符上
没法区分——两段都是合法的注册表名。只有文件系统能分：目录在那儿，就是目录。

**再问字符**：注册表名只允许字母、数字、`-`、`_`。所以 `C:\src`（含 `:`）、
`a/b/c`（两个 `/`）、`./x`（`.` 开头）**永远不会**被当成坐标，
`@latest` 和 `MAJOR.MINOR.PATCH[+build]` 之外的版本串也不会。

**版本串带 build metadata 是常态**，不是特例：注册表发布的每个
`moonbitlang/core` 版本都是 `0.1.20261126+3c0520448` 这种形状。漏掉 `+` 之后的
那一段，坐标就会被当成**路径**——目录不存在，扫了 0 个文件，然后报告一份
「没有发现」的干净报告。**一个没读过目标的扫描器，不该说目标干净。**
所以既不是目录、也不是坐标的目标，一律**报错**（退出码 2），而不是扫个空。

版本从**文件系统**得出，不解析 fetch 的日志：`.repos/<author>/<module>/` 下的
目录就是实际取到的版本，最新的那个就是 `@latest` 解析的结果。fetch 是静默的，
没有日志可解析——**要解析的日志就是可能出错的日志**。

---

## CLI reference

```
usage: scan [<root>] [options]
  --lang <csv>          languages to scan (default: all)
  --rules <path>        rule pack directory or rules.json
                        (default: the rule pack embedded in the artifact)
  --source <path>=<txt> scan an inline source; repeatable. A source given
                        this way needs no filesystem, so it works on every
                        backend
  --format <csv>        console,json,junit,sarif,html,markdown
                        (default: console,markdown; the markdown report is
                        always written as a FILE, never to stdout)
  --out <dir>           write reports into dir instead of stdout
  --fail-on <severity>  critical|high|medium|low|info|never (default: high)
  --shard <i>/<n>       scan only shard i of n
  --ignore <pattern>    extra ignore pattern (repeatable)
  --max-concurrency <n> per-file concurrency (default: 4)
  --incremental         reuse per-file results from --cache-dir
  --cache-dir <dir>     cache location (default: .lunashield-cache)
  --fast-cache          trust (size, mtime) and skip reading unchanged files
                        (implies --incremental; opt-in, mtime is not a content proof)
  --taint <mode>        off|report|strict taint analysis (default: off)
  --baseline <path>     JSON report from an earlier scan; report only new findings
```

`--source` 可以重复。**路径与 `--source` 不能同时给**——一个是目录，一个是内联源码。
`--source` 是让 `js` / `wasm-gc` 这类没有文件系统的后端也能做真实分析的那条路：

```sh
scan --source 'app.py=eval(user_input)' --format console
```

实测（`wasm-gc` 后端）：

```text
LunaShield 0.2.2
files: 1 scanned, 0 skipped, 1 raw hits
findings: 1 (critical 0, high 1, medium 0, low 0, info 0)
app.py:1:1 PY001 [high] Dynamic code execution via eval()
warnings: 0
```

---

## Example

扫一个 registry 模块：

```sh
$ scan riantr/moonbit_markdown@0.1.4 --format console --fail-on never
LunaShield 0.2.2
files: 56 scanned, 17 skipped, 8 raw hits
findings: 2 (critical 0, high 2, medium 0, low 0, info 0)
build_pdf.js:392:36 JS003 [high] DOM XSS via innerHTML assignment
src/mdcli/io_native.mbt:134:13 MB001 [high] Command injection: process.run with untrusted command
warnings: 0
```

扫一棵本地树。这里用 `tests/fixtures/`——它由规则生成器产出、**在版本控制之内**，
所以下面的数字谁都能复现出来（扫仓库根目录则不行：`skipped` 会随本地构建产物漂移）：

```sh
$ scan tests/fixtures --format console --fail-on never
LunaShield 0.2.2
files: 252 scanned, 0 skipped, 85 raw hits
findings: 85 (critical 0, high 61, medium 21, low 3, info 0)
C001/positive.c:1:1 C001 [high] Command injection via system()
C002/positive.c:1:1 C002 [high] Format string from external input
...（85 条 findings，覆盖 13 种语言）
warnings: 9
```

那 9 条 warning 是 MCIL 解析告警：C 规则的夹具是 C 源码，不是 C IR，
MCIL 那条路径读不了它们——**告警不中断扫描**，规则照常出结果。

同一个目标，Markdown 报告的头几行（实测产出，`--format markdown --out out`）：

```markdown
# LunaShield security report - riantr/moonbit_markdown@0.1.4

> Multi-language static application security testing: tree-sitter parsing,
> data-driven rules with CWE and OWASP mapping, and optional taint analysis.

## 1. Acquisition and version pinning

| Item | Value |
| --- | --- |
| Requested target | `riantr/moonbit_markdown@0.1.4` |
| Source root | `.repos/riantr/moonbit_markdown/0.1.4` |
| Rule pack | embedded in the artifact |
| Taint mode | off |
| Analyzer | LunaShield 0.2.2 |
```

SARIF 里的那条结果长这样：

```json
{"version":"2.1.0","$schema":"https://json.schemastore.org/sarif-2.1.0.json",
 "runs":[{"tool":{"driver":{"name":"LunaShield","version":"0.2.2",
 "informationUri":"https://github.com/riantr/LunaShield",
 "rules":[{"id":"JS003","shortDescription":{"text":"DOM XSS via innerHTML assignment"}}]}},
 "results":[{"ruleId":"JS003","level":"error",
 "message":{"text":"DOM XSS via innerHTML assignment"},
 "locations":[{"physicalLocation":{"artifactLocation":{"uri":"build_pdf.js"},
 "region":{"startLine":392,"startColumn":36,"byteOffset":18052}}}],
 "partialFingerprints":{"primaryLocationLineHash":"1907bee0b..."}}]}]}
```

---

## Layout

本仓库是**单一 MoonBit 模块** `riantr/LunaShield`。注册表要求模块命名空间等于
认证用户名，所以历史上那 21 个 `sast/*` 模块已经合并成一个——**注册表每个版本
只服务一个产物**，而那个产物必须是扫描器本身。

```
main.mbt                 根可执行包（moonx 解析的就是它）
moon.mod / moon.pkg      模块清单与根包
src/command/             CLI 实现：scan.mbt（参数解析）/ coord.mbt（坐标判定）/
                         args.mbt（argv）/ run.mbt（异步入口）/ run_sync.mbt（同步入口）/
                         backend.mbt 与 backend_stub.mbt（文件系统层）
libs/core-model/         共享类型：Finding / RawHit / Severity
libs/rule/               规则模型与解析
libs/config/             配置与命令行默认值
libs/source-file/        文件发现与读取（text.mbt 纯，read/discover 需 fs）
libs/lang-registry/      13 种语言的注册表
libs/lang-c/             C IR / CFG 后端
libs/parser/             tree-sitter 封装
libs/query-engine/       查询编译与匹配
libs/scoring/            严重度与评分
libs/cache/              增量缓存
libs/taint/              污点分析
libs/dataflow/           CFG + worklist 引擎（尚未接入流水线）
libs/report/             Console/JSON/JUnit/SARIF/HTML
libs/orchestrator/       流水线编排（scan.mbt 纯核 + tree.mbt 文件系统层）
libs/daemon/             常驻 daemon 协议
apps/scan/               CLI 可执行入口
apps/scan-daemon/        常驻 daemon 可执行入口
apps/rules-validate/     规则验收工具
grammars/mcil/           vendored MCIL（C IR）grammar
grammars/moonbit/        vendored MoonBit tree-sitter 绑定
grammars/ts/             vendored 11 个社区 tree-sitter 语法（裁剪+打补丁+带上游许可证）
rulepacks/official/      84 条规则（生成物）+ 内嵌常量 + 自校验
tests/fixtures/          84 个规则夹具目录（正例/反例/expected.json）
tests/integration/       集成测试
tests/cram/              CLI 端到端测试（23 个用例）
scripts/                 门禁与工具脚本
```

`src/command` 是**应用层**，不在 `libs/` 下：覆盖率门禁衡量的是库代码，CLI 的行为由
cram 端到端套件覆盖。`src/command` 之所以是一个**库包**而不是入口包，是因为模块有
**两个**入口——`apps/scan` 和根包——而两个 main 包不能互相 import。两个入口都是薄转发器。

**为什么语法包是 vendored 的**：注册表上的社区语法包**在钉住的工具链下编译不过**——
它们的 `binding.mbt` 对只有 `Show` impl 的 `CompactError` 调 `e.to_string()`，而 moonc 0.10
不再把 trait 方法提升成方法调用。平时只构建时，`scripts/patch_grammars.py` 能改掉那一行；
但**发布不行**：注册表验收一个发布包时，是拿**依赖的发布版本**从源码重新构建的，那条路上
没有补丁步骤（实测 2026-12-01：vendored 之前 `moon publish --dry-run` 报 10 个错误，每个语法包
一个）。所以语法包被裁剪、打上补丁、连同上游许可证一起提交在 `grammars/ts/`，
`scripts/vendor_grammars.py` 负责再生成——发布包因此只需要 tree-sitter **运行时**一个依赖，
产物完全自包含。

---

## Verification

`scripts/verify.sh` 是**唯一的门禁权威**：14 步，顺序固定，CI 和本地跑的是同一个脚本。

| 步 | 内容 |
|---:|---|
| 1 | 解析依赖（best-effort check 填充 `.mooncakes`） |
| 2 | grammar 兼容补丁（幂等；语法包已 vendored，这里是兜底） |
| 3 | grammar 兼容门禁（有未打补丁的 vendored 绑定就失败） |
| 4 | `moon check` —— **四个后端** |
| 5 | `moon test` —— **四个后端** |
| 6 | `moon fmt --check` + README 的 mermaid 图语法校验 |
| 7 | rules-validate 验收（退出码 0 / 2，带行列诊断） |
| 8 | cram 端到端（**23 个用例**） |
| 9 | 黄金规则包检查（84 条规则，检出率 ≥ 90%，误报率 ≤ 10%） |
| 10 | 行覆盖率门禁（`libs/**` 汇总 ≥ 90%，单文件 ≥ 75%） |
| 11 | 分片等价性（合并后的报告与单次扫描**逐字节相同**） |
| 12 | WASM 目标构建（产出 `scan.wasm`） |
| 13 | C IR 回归（MCIL CFG 基线与 IR 专属规则） |
| 14 | 常驻 daemon（缓存复用、确定性、门禁、baseline、关闭） |

实测：`scripts/check_golden.py` 给出**检出率 100%（84/84）、反例误报率 0%**。
覆盖率门禁：`libs/**` 汇总 **90.7%**（下限 90%），每个文件 ≥ 75%（下限 75%）。

第 4、5 步跑四个后端，是因为模块在 `moon.mod` 里声明了四个后端——
**一个编不过的后端，就是一个声明错了的后端**。

第 10 步的覆盖率分析前会删掉**陈旧的 `.trace.source`**：覆盖率工具读的是编译期
生成的插桩元数据，而一份描述着**已经不存在的源码树**的元数据，会让它去找一个
由绝对路径拼出来的路径。实测踩过两个形态：

```
OSError("@fs.exists(): \".\\libs\\D:\...\libs\\command\\args.mbt\"")   # 合并前的布局
error: invalid source range in 'libs\orchestrator\scan.mbt'            # 改名后的布局
```

同一个门禁也只在 **native** 后端插桩：另外三个后端的 `.trace.source` 描述的是
**另一个文件集合**（`js` 和 `wasm-gc` 上 orchestrator 的文件系统那一半根本不编译）。

---

## The host contract

发布的 wasm 产物**不是自包含**的。它向宿主要 **109 个符号**，宿主必须全部提供：

| 导入模块 | 符号数 | 由谁提供 |
|---|---:|---|
| `moonbitlang/async` | 94 | 使用者工具链自带的 core |
| `__moonbit_fs_unstable` | 13 | 使用者工具链自带的 core |
| `wasi_snapshot_preview1` | 2 | 宿主运行时的 WASI |

产物大小 8,775,148 B。符号清单由 `scripts/qa/wasm_imports.mjs` 从产物自己的
import 段读出来，不是从源码推的。

宿主提供的是**使用者的工具链**，不是这个模块的 pin——所以地板是**工具链版本**，
不是依赖版本。

---

## What this is not

- **不是规则清单**。发布物是扫描器本体，规则只是它的一部分。
- **不是编译器**。它不编译被扫项目，只解析源码。
- **不是全语言覆盖**。13 种语言、84 条规则，覆盖的是常见注入/XSS/密钥/反序列化/
  弱加密/配置缺陷类，不是形式化验证。
- **不是零误报承诺**。黄金夹具给出的是**当前规则集下**的检出率与误报率，
  换了规则集数字会变。
- **`wasm-gc` / `js` 不是完整 CLI**。它们能扫 `--source` 给的源码，
  目录扫描和 `moon fetch` 需要文件系统，只有 `native` 和 `wasm` 有。

---

## License

Apache-2.0
