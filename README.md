# java-agent-skill-guard (`asg`)

## 1. 项目简介与解决的问题

`java-agent-skill-guard`（CLI 短别名 `asg`）是一个**纯离线、零运行时网络请求**的 Java 17 Agent Skill / 插件包静态安全审计器、SHA-256 锁文件校验器与只读事务回滚计划生成器。

随着编程 Agent 生态大量复用社区 `SKILL.md`、YAML/JSON 清单与 `.zip`/`.skill` 技能包，主要风险集中在：

- 清单/YAML 解析器攻击（重复键、别名展开炸弹、过深嵌套、任意反序列化）与非法/保留标识名；
- `.zip`/`.skill` 压缩包路径穿越（Zip Slip）、规范化路径碰撞、高压缩比炸弹及 POSIX 符号链接/设备节点；
- 不可见 Unicode 双向控制符、零宽字符与 Tag Block（`U+E0000..U+E007F`）提示词注入；
- 开发服务器中间件 RPC 后门（如 `_sw_RPC`）、远程下载即执行管道、读取用户凭据与编程 Agent 登录文件；
- 未锁定依赖版本、过宽通配权限、锁文件完整性漂移，以及缺少备份/回滚/校验字段的就地覆盖安装。

**与现有同类工具的边界区分**：

- 本项目**不是**动态沙箱、反病毒引擎或通用 SAST，而是一个面向 Agent Skill / 插件包分发与升级前门禁的轻量级结构与指标检查 CLI；
- 不同于运行时包管理器（如直接执行文件安装/回滚的 `oxrelay`），`asg plan` 严格保持**只读 `--dry-run`**，仅输出可审查的 JSON 增删改与逆序回滚操作计划，不修改目标目录；
- 输出原生兼容 **OASIS SARIF v2.1.0**，便于接入 GitHub Code Scanning 等 CI 门禁。

---

## 2. 已核验参考资料与标准

以下 **25 个**外链均于 2026-12-19 通过 `curl` HTTP `HEAD` 实测返回 **`200`**：

### 灵感来源与行业动态（源自 `intel/corpus.jsonl`）
- Lupovis — Vite backdoor `_sw_RPC` steals Claude Code, Codex and Antigravity logins：[HTTP 200](https://www.lupovis.io/blog/vite-sw-rpc-backdoor-claude-codex-antigravity)
- `oxrelay`（crates.io API 元数据，支持 `--dry-run`/事务回滚的技能与角色 CLI）：[HTTP 200](https://crates.io/api/v1/crates/oxrelay) · GitHub 仓库：[HTTP 200](https://github.com/ncholis/oxrelay)（注：网页路径 `crates.io/crates/oxrelay` 对 curl 返回非 200，故不作直链引用）
- *Nature Machine Intelligence* — *Cumulative agentic skill creation through autonomous development and evolution*：[HTTP 200](https://doi.org/10.1038/s42256-026-01350-5)
- *MCPs and Skills Won't Scale the Agentic SDLC. An iPhone Moment Will*：[HTTP 200](https://blog.owulveryck.info/2026/12/19/mcps-and-skills-wont-scale-the-agentic-sdlc.html)

### 安全标准、规范与核心依赖
- OASIS SARIF v2.1.0 规范：[HTTP 200](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html) · JSON Schema：[HTTP 200](https://json.schemastore.org/sarif-2.1.0.json)
- PKWARE ZIP 文件格式规范 (`APPNOTE.TXT`)：[HTTP 200](https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT)
- Trojan Source 攻击研究：[HTTP 200](https://trojansource.codes/)
- MITRE CWE 定义：[CWE-20](https://cwe.mitre.org/data/definitions/20.html) · [CWE-22](https://cwe.mitre.org/data/definitions/22.html) · [CWE-78](https://cwe.mitre.org/data/definitions/78.html) · [CWE-94](https://cwe.mitre.org/data/definitions/94.html) · [CWE-250](https://cwe.mitre.org/data/definitions/250.html) · [CWE-353](https://cwe.mitre.org/data/definitions/353.html) · [CWE-409](https://cwe.mitre.org/data/definitions/409.html) · [CWE-506](https://cwe.mitre.org/data/definitions/506.html) · [CWE-522](https://cwe.mitre.org/data/definitions/522.html) · [CWE-776](https://cwe.mitre.org/data/definitions/776.html) · [CWE-829](https://cwe.mitre.org/data/definitions/829.html) · [CWE-1007](https://cwe.mitre.org/data/definitions/1007.html)
- 上游开源依赖：[SnakeYAML](https://github.com/snakeyaml/snakeyaml) · [jackson-databind](https://github.com/FasterXML/jackson-databind) · [JUnit 5](https://junit.org/junit5/) · [Apache Maven](https://maven.apache.org/)

---

## 3. 开源复用清单 vs 自研胶水代码

| 层次 | 复用组件 / 标准 | 版本 | 用途 |
| --- | --- | --- | --- |
| YAML 解析 | `org.yaml:snakeyaml` | `2.2` | `SafeConstructor` + 加固 `LoaderOptions`（禁用重复键/递归键、限制码点数/嵌套深度/别名数） |
| JSON 读写 | `com.fasterxml.jackson.core:jackson-databind`（含 `jackson-core` / `jackson-annotations`） | `2.17.2` | `STRICT_DUPLICATE_DETECTION`、`FAIL_ON_TRAILING_TOKENS`、嵌套限制与确定性 LF 输出 |
| 归档 / IO / 摘要 | JDK 17 标准库 (`java.nio.file`, `java.util.zip.ZipFile`, `java.security.MessageDigest`) | Java 17 | 目录遍历、只读 ZIP 读取、流式上限解压统计与 SHA-256 摘要 |
| 单测框架 | `org.junit.jupiter:junit-jupiter` | `5.10.3` | 单元测试与 CLI 端到端断言 |
| 构建插件 | `maven-resources-plugin` / `maven-compiler-plugin` / `maven-surefire-plugin` / `maven-jar-plugin` / `maven-shade-plugin` | `3.3.1` / `3.13.0` / `3.2.5` / `3.4.2` / `3.5.0` | UTF-8 编译 (`-Xlint:all`)、测试与可执行 shaded JAR 打包 |

自研部分仅包含围绕上述成熟库的薄层规则编排、ZIP Central Directory POSIX 模式位/加密位只读解析（依据 `APPNOTE.TXT`）、`skills-lock.json` 生成与校验、只读事务回滚计划以及 SARIF v2.1.0 序列化与 CLI 入口。

---

## 4. 规则一览（`ASG001`..`ASG012`）

| 规则 | 级别 | CWE | 检测内容 |
| --- | --- | --- | --- |
| `ASG001` | ERROR | CWE-20 / CWE-776 | 清单/`SKILL.md` frontmatter 解析失败、重复键、缺少 `name`/`description`、超长字段、YAML 别名/嵌套限制违规 |
| `ASG002` | ERROR | CWE-20 | 非法标识/slug/namespace、路径穿越字符（`..`、斜杠、盘符/UNC）或与 Windows 设备/保留名冲突 |
| `ASG003` | ERROR | CWE-22 | `.zip`/`.skill` Zip Slip 穿越、绝对路径/盘符/UNC/反斜杠、NUL 字节及规范化后重复条目 |
| `ASG004` | ERROR | CWE-409 | 归档条目数/解压总字节/压缩比（`> 100x`）超限，以及加密条目、符号链接、FIFO/设备/socket 等特殊元数据 |
| `ASG005` | ERROR | CWE-1007 | 不可见 bidi 控制/隔离符（`U+202A..U+202E`、`U+2066..U+2069`）、零宽字符（`U+200B..U+200F`、文内 `U+FEFF`）及 Tag Block（`U+E0000..U+E007F`） |
| `ASG006` | ERROR | CWE-506 | 开发服务器/中间件 RPC 后门特征（`_sw_RPC`、带执行/凭据访问的 Vite/webpack 中间件钩子、无鉴权本地 `/rpc`\|`/exec` 监听） |
| `ASG007` | ERROR | CWE-78 / CWE-94 | 远程下载即执行管道（`curl\|sh`、`wget\|bash`、`irm\|iex`）、`powershell -EncodedCommand`/`-enc` 及动态 base64 `eval`/`exec` |
| `ASG008` | ERROR | CWE-522 | 捆绑脚本、钩子或代码块引用 `.ssh`、`.aws`、`.kube`、`.env`（忽略 `.env.example` 与 `process.env`）及编程 Agent 登录/令牌文件 |
| `ASG009` | WARNING | CWE-829 | 未精确锁版本的 `npx`、`@latest`、无 40 位 SHA 的 `git+`/`--git` 安装、无 SHA-256 校验的远程脚本/归档下载 |
| `ASG010` | WARNING | CWE-250 | 通配符权限（`*`/`**`/`all`/`0.0.0.0/0`）、无白名单的 `shell`/`network`/`fs`/`env` 布尔授权或绕过开关 |
| `ASG011` | ERROR | CWE-353 | 相对于 `skills-lock.json` 的新增/删除/篡改/大小不匹配，或锁文件本身格式错误、含不安全/重复路径 |
| `ASG012` | WARNING | CWE-353 | 安装/生命周期配置开启不安全就地覆盖、禁用原子/dry-run 模式，或缺少备份、回滚、校验和元数据 |

---

## 5. CLI 命令与实测结果

### 退出码
- `0`：正常通过（非 `--strict` 模式下即便存在发现项也返回 `0`）
- `1`：参数错误、目标不存在、策略/输入无效或单文件超限
- `2`：`--strict` 模式下存在未抑制的发现项，或 `demo` 自检未全通过

### 实测环境与构建结果
- `java`（PATH）：Microsoft OpenJDK `17.0.21.0.2`
- `JAVA_HOME` / Maven 运行时：Eclipse Adoptium Temurin `17.0.20.1` + Apache Maven `3.9.5`
- 构建命令：`mvn -B test package`（`UTF-8` 源码编码与测试 JVM `-Dfile.encoding=UTF-8`，编译开启 `-Xlint:all`，零警告通过）
- 单测结果：`Tests run: 21, Failures: 0, Errors: 0, Skipped: 0`
  - `ArchiveAndYamlSecurityTest`: 6/6 通过
  - `AuditRulesTest`: 10/10 通过
  - `CliAndSarifTest`: 3/3 通过
  - `LockAndPlanTest`: 2/2 通过
- 打包产物：
  - 薄包：`target/java-agent-skill-guard-0.1.0.jar`（`99,651` 字节）
  - 可执行 Fat JAR：`target/java-agent-skill-guard-0.1.0-all.jar`（`2,732,674` 字节）

### 常用命令与实测输出摘要

```bash
# 查看版本与规则清单
java -Dfile.encoding=UTF-8 -jar target/java-agent-skill-guard-0.1.0-all.jar --version
# -> exit 0, output: 0.1.0

java -Dfile.encoding=UTF-8 -jar target/java-agent-skill-guard-0.1.0-all.jar rules --format json
# -> exit 0, rules_count=12 (ASG001..ASG012)

# 运行自包含良性 + 对抗合成演示（自动清理临时目录）
java -Dfile.encoding=UTF-8 -jar target/java-agent-skill-guard-0.1.0-all.jar demo
# -> exit 0, allPassed=true, benignScenarios=1, benignFalsePositives=0,
#    adversarialScenarios=7, adversarialDetected=7, adversarialMissed=0,
#    dryRunPlanVerified=true, tempDirCleaned=true

# 审计干净示例包（严格模式）
java -Dfile.encoding=UTF-8 -jar target/java-agent-skill-guard-0.1.0-all.jar audit examples/clean-skill --strict
# -> exit 0, filesScanned=4, total=0

# 审计合成漏洞示例包并输出 OASIS SARIF v2.1.0
java -Dfile.encoding=UTF-8 -jar target/java-agent-skill-guard-0.1.0-all.jar audit examples/vulnerable-skill --format sarif --strict
# -> exit 2, schema=https://json.schemastore.org/sarif-2.1.0.json, version=2.1.0,
#    rules=12, results=21 (ASG002=2 ASG005=1 ASG006=1 ASG007=1 ASG008=1 ASG009=3 ASG010=3 ASG011=4 ASG012=5)

# 使用 JSON 策略文件抑制已审阅条目
java -Dfile.encoding=UTF-8 -jar target/java-agent-skill-guard-0.1.0-all.jar audit examples/vulnerable-skill --policy examples/policy-suppress-unpinned.json --strict
# -> exit 2, total=18, error=10, warning=8, suppressed=3

# 生成并校验锁文件
java -Dfile.encoding=UTF-8 -jar target/java-agent-skill-guard-0.1.0-all.jar lock examples/clean-skill
# -> exit 0, fileCount=3 (SKILL.md, manifest.json, scripts/format.sh)

java -Dfile.encoding=UTF-8 -jar target/java-agent-skill-guard-0.1.0-all.jar verify examples/clean-skill --lock examples/clean-skill/skills-lock.json --strict
# -> exit 0, total=0

# 篡改副本后再次校验
# -> exit 2, total=1 (ASG011=1)

# 只读 --dry-run 事务升级与逆序回滚计划（不修改目标目录）
java -Dfile.encoding=UTF-8 -jar target/java-agent-skill-guard-0.1.0-all.jar plan examples/clean-skill examples/vulnerable-skill
# -> exit 0, dryRun=true, targetMutated=false, add=3, replace=1, remove=2, unchanged=0, rollbackOps=6

# 不存在的目标路径
java -Dfile.encoding=UTF-8 -jar target/java-agent-skill-guard-0.1.0-all.jar audit <missing-path>
# -> exit 1
```

---

## 6. 示例夹具与目录结构

- `examples/clean-skill/`：最小合规技能包（含 `SKILL.md`、`manifest.json`、`scripts/format.sh` 及由 `asg lock` 生成的 `skills-lock.json`）。
- `examples/vulnerable-skill/`：纯合成漏洞演示夹具（含无效 slug、双向控制符、`_sw_RPC` 中间件钩子、`curl|sh`、凭据路径引用、未锁定依赖、通配权限、失配锁文件与就地覆盖配置；不含任何真实密钥、令牌或有效外链）。
- `examples/policy-suppress-unpinned.json`：按路径与规则抑制 `ASG009` 的策略示例。
- `.gitattributes`：锁定文本与夹具文件为 LF 行尾，确保跨平台 SHA-256 锁文件一致。

---

## 7. 诚实局限性

1. **纯离线静态结构与指标审计**：不执行目标脚本，不是动态沙箱、容器隔离或杀毒引擎。
2. **模式匹配存在绕过与误报可能**：针对混淆、多层编码、运行时拼接的脚本或非常规凭据读取路径可能漏报；注释外提及敏感路径字面量也可能触发告警，需结合 `--policy` 人工复核。
3. **只读事务计划**：`plan` 命令仅输出确定性的只读 JSON 增删改与逆序回滚序列，不执行真实文件替换、备份或回滚落盘。
4. **ZIP 元数据边界**：Central Directory 只读解析覆盖标准 32 位 EOCD 与常见 POSIX 模式位/加密位，不含 Zip64 扩展条目解析；遇到未知格式或损坏压缩包会保守告警并拒绝解压。
5. **CI 状态**：`.github/workflows/ci.yml` 已配置 `ubuntu-latest` + Temurin JDK 17 自动执行 `mvn -B test package` 与 `demo` 烟雾检查，云端首次运行结果需在推送后于 GitHub Actions 查看。
