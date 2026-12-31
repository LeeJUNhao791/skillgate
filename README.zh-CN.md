# SkillGate

[English](README.md) · [简体中文](README.zh-CN.md)

[![CI](https://github.com/LeeJUNhao791/skillgate/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/LeeJUNhao791/skillgate/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/LeeJUNhao791/skillgate)](https://github.com/LeeJUNhao791/skillgate/releases/latest)
[![MIT License](https://img.shields.io/badge/license-MIT-green)](LICENSE)

**AI Agent Skill 生态的 `cargo publish --dry-run`**：纯 Python 3.11+ 标准库、零第三方依赖、完全离线，一键审计技能包的可移植性、提示词注入与命令注入隐患、跨宿主兼容性、试运行契约与发布溯源清单。

> 稳定版 [**v0.1.0**](https://github.com/LeeJUNhao791/skillgate/releases/tag/v0.1.0)：GitHub 标签 `v0.1.0` 与 `pyproject.toml` 中的 `0.1.0` 一致；`skillgate --version` 输出 `skillgate 0.1.0`（发布至 PyPI 后可通过 `pip install skillgate` 安装）。参见 [CHANGELOG.md](CHANGELOG.md)。

![SkillGate 15 秒终端实机演示（clean-skill 与 poisoned-skill 门禁对比）](docs/assets/skillgate-demo.gif)

![SkillGate 离线 PASS 与 FAIL 对比示意图（涵盖 Pack、Poison、Host、Trial、Provenance 五道门禁）](docs/assets/skillgate-demo.svg)

*合成示例：`examples/clean-skill` 通过全部静态门禁（退出码 `0`），`examples/poisoned-skill` 拦截父目录逃逸、隐藏双向 Unicode、`curl | sh` 管道执行、未锁版本安装、硬编码本机路径、密钥前缀（自动脱敏）及宿主命名不一致（退出码 `1`）。*

## 15 秒快速体验

核心 CLI 与测试套件仅依赖 **Python 3.11+ 标准库**，无需安装任何第三方包或联网，直接在仓库根目录运行（或执行 `pip install --no-deps -e .`；发布至 PyPI 后可执行 `pip install skillgate`）：

```sh
# 1. 自检 SkillGate 自带的便携式 Skill（PASS -> 退出码 0）
python -B -m skillgate check skills/skillgate --strict-network --format markdown

# 2. 查看投毒夹具被拦截的 10 项隐患（FAIL -> 退出码 1）
python -B -m skillgate check examples/poisoned-skill --format markdown

# 3. 审计示例并生成确定性 JSON + Markdown + 静态 HTML + SVG 徽章
python -B -m skillgate check examples/clean-skill --out demo-report

# 4. 默认安全模式静态校验试运行契约（不执行命令，记录 trial: skipped_untrusted）
python -B -m skillgate check examples/clean-skill --trial examples/clean-trial.json

# 5. 运行标准库单元测试套件
python -B -m unittest discover -s tests -v
```

`--out <new_dir>` 仅向**不存在的新目录**写入四份确定性产物：`report.json`、`report.md`、零脚本静态 `report.html` 和 `skillgate-badge.svg`。若目标路径已存在（哪怕是**空目录**），工具直接拒绝覆盖并返回 `E_OUTPUT_EXISTS`（退出码 `2`）。

## 五道审计门禁

| 门禁 | 模块 | 检查内容 |
|---|---|---|
| **1. 包边界与可移植性** | `skillgate/pack_gate.py` | 校验常规非符号链接 `SKILL.md`（区分大小写）、扁平单行 YAML 前置元数据（`name` / `description`）、本地相对 Markdown 链接与行内路径（`scripts/`、`references/`、`assets/`）；拦截父目录逃逸（`../`）、绝对路径、逃逸符号链接/联接点、缺失文件与特殊设备文件。 |
| **2. 静态投毒与供应链卫生** | `skillgate/poison_gate.py` | 扫描 `SKILL.md`、Markdown 文档与脚本中的零宽/双向控制/标签块 Unicode（`U+200B..U+200F`、`U+202A..U+202E`、`U+2060..U+2064`、`U+2066..U+2069`、文件中段 `U+FEFF`、`U+E0000..U+E007F`）、管道远程执行（`curl`/`wget`/`irm` 接入 shell/iex）、未锁版本 `pip install` / `npx` / Git 依赖、硬编码本机路径（`/Users/`、`/home/`、`C:\Users\`）、常见密钥前缀（`ghp_`、`github_pat_`、`sk-`、`AKIA`、`AIza`，报告中自动脱敏），支持 `--strict-network` 外部域名白名单校验。 |
| **3. 跨宿主兼容性** | `skillgate/host_gate.py` | 覆盖 Claude Code、Codex、Gemini CLI 与 Cursor 规范（`--host all\|claude\|codex\|gemini\|cursor`）：目录名与 `SKILL.md` `name` 小写连字符 slug 一致性、非空 `description`（超过 1024 字符告警）、`SKILL.md` 超过 1000 行未拆分告警，以及 Markdown 链接强制 POSIX 正斜杠 `/`。 |
| **4a. 试运行契约** | `skillgate/trial_gate.py` | 传入 `--trial <contract.json>` 时默认仅校验契约结构（`trial: skipped_untrusted`）而不执行命令；仅在显式传入 `--trust-commands` 后，才会在隔离的临时副本目录中按 `shell=False` 逐条执行声明的 `argv` 步骤。 |
| **4b. 发布溯源核验** | `skillgate/provenance_gate.py` | 传入 `--manifest <manifest.json> --expected-commit <sha>`（及可选 `--published-artifact <zip>`）后，离线校验提交哈希、制品与测试记录 SHA-256 摘要及 ZIP 安全元数据，并如实标记 `release_verified: false`。 |

## CLI 参数与退出码

```text
python -B -m skillgate check <target_dir>
  [--host all|claude|codex|gemini|cursor]
  [--strict-network] [--allow-host DOMAIN ...]
  [--fail-on-warning]
  [--trial CONTRACT_JSON] [--trust-commands]
  [--manifest MANIFEST_JSON --expected-commit SHA] [--published-artifact ZIP]
  [--format json|markdown] [--out NEW_DIR]
```

| 退出码 | 含义 |
|---|---|
| `0` | 所有启用门禁均通过（默认允许 warning 级提示，传入 `--fail-on-warning` 时告警亦判定失败）。 |
| `1` | 存在失败门禁（若指定合法 `--out`，仍会写出完整报告与 `FAIL` SVG 徽章）。 |
| `2` | 参数错误（`E_ARGUMENT`）、输入不可读（`E_INPUT_INVALID` / `E_READ_ERROR` / `E_IO`）、JSON/契约非法（`E_JSON` / `E_SCHEMA`）或输出目录已存在（`E_OUTPUT_EXISTS`）。 |

## GitHub Action (`action.yml`) 与自带 Skill (`skills/skillgate`)

可在仓库 PR 工作流中直接引用复合 Action 拦截问题 Skill：

```yaml
- uses: actions/checkout@v4
- uses: LeeJUNhao791/skillgate@v0.1.0
  with:
    target_dir: skills/my-skill
    strict_network: "true"
    out_dir: skillgate-report
```

项目同时自带独立便携式 Skill [skills/skillgate/SKILL.md](skills/skillgate/SKILL.md)，其自身通过 `skillgate check skills/skillgate --strict-network` 零问题自检。

## 可选只读 MCP 适配器 (`server.py`)

针对 MCP 客户端，项目提供解耦的只读适配层 [server.py](server.py)（依赖锁定于 [requirements-mcp.txt](requirements-mcp.txt)），仅暴露唯一工具：

- `skillgate_audit(skill_dir: str, host: str = "all")` —— 标注 `read_only_hint=True` 与 `open_world_hint=False`。
- 仅执行静态 Pack、Poison、Host 三道门禁；绝不传入 `--trust-commands`、绝不写磁盘文件、绝不发起网络请求。

```sh
pip install -r requirements-mcp.txt
python server.py
```

## 诚实边界与已知限制

- **并非运行时安全沙箱或安全认证**：静态扫描仅覆盖已声明的正则与路径规则，不保证拦截刻意混淆的载荷、运行期动态下载或传递依赖。
- **`--trust-commands` 继承宿主权限**：启用试运行后命令会在临时复制目录中以当前用户权限执行（`shell=False`），并非虚拟机或容器沙箱；未人工审阅前切勿启用 `--trust-commands`。
- **`release_verified` 保持 `false`**：溯源门禁仅在离线状态下比对用户提供的本地清单、SHA-256 与 ZIP 元数据，不会重跑测试记录，也不验证密码学签名或下载来源真实性。
- **不泄露宿主机绝对路径**：所有报告仅记录目录基名、包内相对 POSIX 路径与确定性 `package_sha256` 指纹。

## 贡献、安全与开源协议

请参阅 [CHANGELOG.md](CHANGELOG.md)、[CONTRIBUTING.md](CONTRIBUTING.md)、[SECURITY.md](SECURITY.md) 与 [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)。采用 [MIT License](LICENSE) 开源。
