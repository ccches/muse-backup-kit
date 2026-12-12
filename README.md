# Muse Backup Kit (`muse-backup-kit`)

一个面向 **Meta Muse**（按已测双层布局 `/home/hatch` + `/home/hatch/workspace/` 设计，并兼容单层目录）的 **Core-First 私人备份、校验与文件恢复工具包**（`v1.13.0`，符合开放 Agent Skills `SKILL.md` 规范，纯 Python 3 标准库零依赖，代码本身不联网、不上传）。

> **先看边界（不是完整克隆，也不是绝对脱敏）**
> 这是 `core` 私人备份，不是完整克隆，也不是绝对脱敏工具。默认不含 Spaces 源码与数据（`app.db`）、uploads/媒体、OAuth/登录态、头像语音原物和平台实时状态；单文件超 `25MB` 默认跳过并告警。凭证类文件按文件名硬排除，正文与清单预览做 **best-effort 疑似秘密扫描**——裸密钥和未覆盖形态仍可能漏检，备份包绝不公开，上传前必须外部强加密。**恢复只还原文件：不会自动重新注册 cron，不会恢复 Spaces 数据、登录态或实时状态；这些要按交接说明现查重建。**

> **默认范围说明（`--profile core`）**
> * **默认包含**：`SOUL.md`、`IDENTITY.md`、`USER.md`、`PROACTIVE_PREFERENCES.md`、`MEMORY.md`、整理记忆（Layer-1 `memory/` 及 Layer-2 `workspace/memory/` 下非派生/非运行时子目录中的 `.md`/`.txt` 文档）、`goals/`、`your_files/`（单文件超 `25MB` 默认跳过并告警）、`workspace/user/` 与 `user/` 下的自写 Markdown 文档（例如计划、到期、清单类 Markdown）、`custom-skills/`（**默认包含第三方已安装 skill**，可按需用 `--exclude <glob>` 排除）、`custom-connectors/`、`cron.d/` 下的定义文件（排除 `archive/`/`archived/`/`disabled/`/`old/` 及 `*.disabled`/`*.bak`，其他自定义命名归档如 `_archive/` 或已过期一次性任务仍可能保留）、`config/` 与顶层非隐藏 JSON/YAML/TOML 配置文件（已排除 `.xkit_state.json` 等隐藏状态文件及 `*_state.json`/`*.pid`/`*.lock`/`*.log`，但不能仅凭目录保证其余文件均非敏感或纯人工编写）。
> * **默认不包含（需显式 `--include` 才收）**：Spaces 源码（`spaces_code`）、Space 数据库 `app.db`（`spaces_data`，默认不含，只有显式选择才收并会告警）、派生/临时记忆与 Layer-2 机器日志（`derived_memory`，含 `memory/bank/`、`memory/derived/`、`memory/shopping/`、`workspace/memory/*.json` 等）、`user/` 下非 Markdown 数据（`user_data`）、`imagine_media/`/`media/`/`uploads/`（`media`）、本地 `avatars/` 目录（`avatars`，不含托管头像或语音原物）、`research/` 与 `research_notes/`（`research`），以及其他工作区杂项/归档 cron/运行时小文件（`workspace_files`）。
> * **按文件名硬排除**：`.env`、`api-key*`、`*.pem`、`*.key`、`id_rsa*`、`*credential*`、`secret*`、`token*` 等凭据文件名（`MANIFEST.json` 中仅记计数，不写凭据路径）。

---

## 冷启动（先 dry-run，确认后再出包）

> **提前预告（第三方脚本执行审批）**：在 Meta Muse Secure VM 中，首次运行从 GitHub 拉取的第三方 Python 脚本**可能触发**平台执行风险确认弹窗——这是正常的安全机制。本工具全部脚本仅用 Python 3 标准库、零外部依赖、无网络请求；脚本默认 `dry-run` 不写备份文件，默认只打本地 `.zip`，`--execute` 出包后默认自动跑一次空目录恢复演练。

### 方式 1：直接发给你的 Muse 一句话（推荐）
把下面这句话复制发给 Muse 即可：

> 用 https://github.com/ccches/muse-backup-kit 备份我的 Muse，先 dry-run 发我确认，默认 core 加 Spaces 源码，凭证文件硬排除并做疑似秘密扫描，只打本地 zip，打完校验并空目录恢复演练。

*(如果只需要核心人格/记忆/技能、不需要 Spaces 源码，把“加 Spaces 源码”去掉即可。)*

### 方式 2：终端冷启动命令（dry-run 先行 → 确认后 `--execute` 自动演练）
```bash
# 第一步：克隆到本地临时目录并运行只读 dry-run 预览（克隆本身会写入 /tmp；脚本 dry-run 不写备份文件）
git clone https://github.com/ccches/muse-backup-kit.git /tmp/muse-backup-kit && python3 /tmp/muse-backup-kit/muse-backup/scripts/backup_muse.py --profile core --include spaces_code

# 第二步：审完清单确认无误后，加 --execute 写出本地 zip（默认自动运行空目录演练，并打印包 SHA-256 供另存到包外）
python3 /tmp/muse-backup-kit/muse-backup/scripts/backup_muse.py --profile core --include spaces_code --execute
```

---

## 核心能力与边界

* **双层与单层目录适配**：
  * 按已测的 Muse 双层布局（`/home/hatch/` + `/home/hatch/workspace/`）设计，并兼容单层布局。
  * 误传 `--workspace /home/hatch/workspace` 时自动收敛到父目录 `/home/hatch`；恢复时误传 `--target /home/hatch/workspace` 也会自动避免 `workspace/workspace/` 嵌套。
  * 自动剪枝 Linux Home 下 `.bash_history`、`.ssh/`、`.npm/`、`.local/`、`.nvm/` 等系统与缓存目录。
* **本地出包 + 双向 `dry-run` 闸门 + 出包自动演练**：
  * **工具本身只在本地出包，不联网、不上传**（默认 `.zip`，可选 `.tar.gz` 或 `dir` 目录快照）。配套手册 [destinations.md](./muse-backup/references/destinations.md) 另有手动存入私有 GitHub 仓或云盘的参考做法，上传前应外部强加密。
  * `backup_muse.py` 与 `restore_muse.py` 不传 `--execute` 均默认 `dry-run`，不写备份或目标恢复文件。
  * `--format dir` 默认拒绝覆盖已有非空目录；`--overwrite-dir` 仅允许替换已有 `MANIFEST.json` 的既有快照目录并保留 `.git/`。
  * **出包自动空目录演练（`auto-drill`）**：每次 `--execute` 写出产物后，自动在隔离临时空目录中校验 `MANIFEST.json` 与逐文件解压还原（写入后二次核验 SHA-256 并自动清理临时目录）；演练失败返回退出码 6 报错（**此时包文件可能已落盘，失败的包不要当作可用备份**；仅显式 `--no-drill` 才跳过）。
* **完整性校验与包外哈希**：
  * 逐文件 SHA-256 校验 + `STATE_INVENTORY.json` / `RESTORE_NOTE.md` / `tools/restore_muse.py` / `HANDOVER.md` 哈希校验 + **全包未登记条目与危险路径拒绝**（根目录多塞文件、`../` 路径穿越、`/abs` 绝对路径、反斜杠、重复条目、符号链接在 `--verify-only` 即拒绝）。
  * **零密钥管理包外哈希校验**：`--execute` 出包时会单独打印外层包 SHA-256；**只有当你将该哈希另存到包外（密码管理器或另一台设备），并在恢复/校验时传回 `--expect-sha256 <保存的哈希>` 时，才能真正完成包外信任校验并挡住文件与 `MANIFEST.json` 的同步篡改**（不传 `--expect-sha256` 时无法检出同步篡改；目录快照的包外哈希不覆盖 `.git/`）。
* **凭证文件硬排除 + best-effort 疑似秘密扫描**：
  * 凭证类文件按文件名硬排除（`MANIFEST.json` 不记录其路径）。
  * 正文文本、二进制字节、文件名、`HANDOVER.md` 及 `STATE_INVENTORY.json` 预览复用同一套规则引擎（[secret_scanner.py](./muse-backup/scripts/secret_scanner.py) + [secret_rules.json](./muse-backup/scripts/secret_rules.json)，含厂商前缀表、复合危险后缀表、分号连接串内嵌键规则与启动期规则表自检）。`strict` 模式命中即中止等待人工确认（退出码 2），`redact` 模式对已命中项做脱敏或隔离。
  * **明确限制**：扫描只是 **best-effort**，不是绝对脱敏。表外厂商裸密钥、HTTP Basic、Azure SAS、无用户名 Redis URL、含空格或特殊标点的值、超长值尾部、PGP 私钥块等未覆盖形态仍可能漏检。
  * **`strict` 误报白名单**：推荐由操作者传入外部 `--secret-allowlist /tmp/allowlist.json`（`path_lines` 强制 12–64 位 `line_sha256` 防行号漂移，完整相对路径 glob 不匹配裸文件名）或 `--allow-secret-path "path:RULE1,RULE2"`；源内行内注释 `muse-backup: allow-secret[RULE]` 与 `.muse-backup-allowlist.json` 默认不信任（需显式 `--trust-source-exemptions`），所有豁免均在 `warnings[]` 与输出中点名。
* **护栏与交接支持**：
  * 空包保护（0 文件退出码 3）、`strict` 单层拒绝（退出码 5，可加 `--allow-flat`）、0 core 告警、超 25MB 跳过告警（可加 `--fail-on-oversized` 退出码 7 拒绝）、同秒重跑 `-01` 重命名告警（可加 `--no-rename-on-collision` 拒绝）、cron 与裸五段式 crontab 邻行 UUID 迁移告警；OS 级探针（`crontab -l`、`ss`/`lsof`）默认关闭。
  * 每个备份包离线内嵌 `tools/restore_muse.py`，并支持 `--handover HANDOVER.md`（结构化校验：1 标题最多算 1 节、每节需有效字数与可核对锚点或显式写「无」，模板包含「原物清单」「待办权威源」「现查清单」；**注意：结构校验只查格式与锚点存在性，不验证交接内容是否准确或过期**）。
  * **语义恢复参考**：作者本人一份真实 `core` 包（配现填 `HANDOVER.md`）的非盲语义恢复评分为 **17.5/20**，仅作示例，不代表所有用户的保证；实际恢复完整度取决于你的记忆、交接说明和所选可选区。实时服务器状态与 OAuth 登录态不装入备份包，需在迁移后按交接说明现查重建。
* **其他已知限制**：
  * **文件系统元信息**：空目录、POSIX 可执行位（`chmod +x`）和原文件 `mtime` 不会自动还原。
  * **不可公开分享**：记忆正文与笔记中天然包含个人身份、项目与主机标识，备份包仅限本地保存或强加密后私有存储，绝不公开。
* **配套交接手册**：内置 [runtime-handover.md](./muse-backup/references/runtime-handover.md) 与 [restore-guide.md](./muse-backup/references/restore-guide.md)，覆盖托管 Spaces（`app.db` 一致性备份）、`cron.d`/`/loop` 防重跑切换、后台服务器端口与 7 步迁移顺序。

---

## 目录结构

```text
muse-backup-kit/
├── README.md
├── LICENSE
├── tests/
│   └── frozen_v1/                     # 仓库工程回归集（repo_eng_v1，固定种子 + 全包明文扫描 + R20 手动评分模板）
│       ├── run_frozen_v1.py           # 一条命令输出仓库工程回归分数表（仅与本套件历史版本对比）
│       ├── fixture_gen.py             # 固定种子（SEED=20261211）合成夹具生成器
│       ├── R20_MANUAL_RUBRIC.md       # 真实数据 R20 语义恢复手动流程与判分表模板
│       └── README.md
└── muse-backup/                       # 可直接安装的 Skill 目录（目录名与 SKILL.md 的 name 一致）
    ├── SKILL.md                       # Skill 主指令（核心包提醒 + 默认本地 zip + 自动恢复演练）
    ├── references/
    │   ├── destinations.md            # 手动存入私有库 / 云盘的参考做法（工具本身不联网）
    │   ├── restore-guide.md           # 校验、文件恢复与带外状态重建指南
    │   └── runtime-handover.md        # 托管 Spaces / app.db / cron 计划 / 后台服务器交接手册
    ├── assets/
    │   ├── backup-config.example.json    # 可选的持久化偏好配置模板
    │   └── secret-allowlist.example.json # 审计级秘密扫描白名单模板
    └── scripts/
        ├── secret_rules.json          # 数据表驱动的厂商前缀、复合危险后缀与连接串密钥规则表
        ├── secret_scanner.py          # best-effort 疑似秘密扫描引擎（含规则表启动自检）
        ├── discover_muse.py           # 识别 Muse 双层/单层路径、区分核心包与可选区
        ├── inventory_runtime.py       # 盘点 Spaces / app.db / custom-connectors / cron / 本地 avatars
        ├── backup_muse.py             # 默认 dry-run 预览，--execute 写本地包并自动演练
        ├── restore_muse.py            # SHA-256 校验、--expect-sha256 比对、--drill 演练与文件恢复
        └── test_skill.py              # 合成双层结构端到端自动化测试套件
```

---

## 常驻安装到 Meta Muse（可选）

如果不想每次临时 clone，可直接将 `muse-backup/` 复制到你的 Muse 技能目录：

```bash
git clone https://github.com/ccches/muse-backup-kit.git /tmp/muse-backup-kit
cp -r /tmp/muse-backup-kit/muse-backup ~/workspace/custom-skills/muse-backup
```

*(其他支持 Agent Skills 的工具可按各自约定复制到对应 skills 目录，例如 `.agents/skills/muse-backup/` 或 `.claude/skills/muse-backup/`。)*

---

## 常用命令行参考

```bash
# 1. 查看范围盘点与运行时状态（只读，不写备份文件）
python3 muse-backup/scripts/discover_muse.py --workspace /home/hatch
python3 muse-backup/scripts/inventory_runtime.py --workspace /home/hatch

# 2. 默认 dry-run 预览（不写备份文件）
python3 muse-backup/scripts/backup_muse.py --workspace /home/hatch --output ./backups --profile core

# 3. 确认后加 --execute 生成本地 zip（默认自动跑空目录演练；加 --include spaces_code 可顺带收 Spaces 源码）
python3 muse-backup/scripts/backup_muse.py \
  --workspace /home/hatch \
  --output ./backups \
  --profile core \
  --include spaces_code \
  --execute

# 4. 独立校验（强烈建议传入出包时另存到包外的 --expect-sha256）与空目录恢复演练
python3 muse-backup/scripts/restore_muse.py --backup ./backups/muse-backup-20261211-160000Z.zip --verify-only --expect-sha256 "<saved-outside-sha256>"
python3 muse-backup/scripts/restore_muse.py --backup ./backups/muse-backup-20261211-160000Z.zip --drill

# 5. 恢复文件到目标目录（先默认 dry-run 预览，确认后再加 --execute）
python3 muse-backup/scripts/restore_muse.py --backup ./backups/muse-backup-20261211-160000Z.zip --target /home/hatch
python3 muse-backup/scripts/restore_muse.py --backup ./backups/muse-backup-20261211-160000Z.zip --target /home/hatch --execute
```

---

## 运行仓库自测与工程回归（`repo_eng_v1`）

```bash
# 1. 合成双层结构端到端自动化测试套件
python3 muse-backup/scripts/test_skill.py

# 2. 仓库工程回归集（repo_eng_v1，固定种子合成数据；只与本套件历史版本对比防退化，不是独立外部冻结卷，分数不可与外部测试互换）
python3 tests/frozen_v1/run_frozen_v1.py
```
