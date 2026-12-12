# Muse Backup Kit (`muse-backup-kit`)

一个面向 **Meta Muse Secure VM 真实双层结构**（`/home/hatch` + `/home/hatch/workspace/`）的 **Core-First 核心状态安全备份、校验与恢复工具包**（`v1.13.0`，符合开放 Agent Skills `SKILL.md` 规范，纯 Python 3 标准库零依赖）。

> **重要范围说明（默认是 `core` 核心包，不是“全量/full backup”）**
> 本工具默认采用 **`--profile core`（核心包）**，**绝不盲目全盘打包**：
> * **默认包含（`--profile core`）**：`SOUL.md`、`IDENTITY.md`、`USER.md`、`PROACTIVE_PREFERENCES.md`、`MEMORY.md`、人工/整理记忆（`memory/` 与 `workspace/memory/` 中的 `.md` 文档）、`goals/`、`your_files/`、**`workspace/user/` 与 `user/` 下的自写 Markdown 文档**（如 `mini-orchestrator-plan.md`、`service-expiry.md`、`tools-watchlist.md`）、`custom-skills/`（可用 `--exclude <glob>` 排除指定第三方已安装 skill）、`custom-connectors/`、现行 `cron.d/`、非敏感人工配置。
> * **默认不包含（运行时杂项已收紧，均需显式 `--include` 按需加收）**：Spaces 源码（`spaces_code`）、Space 数据库 `app.db`（`spaces_data`，默认永不开启）、派生/临时记忆（`memory/bank/`、`memory/derived/`、`memory/shopping/`、`workspace/memory/*.json` 机器日志）、`user/` 下非文档状态数据（`user_data`）、`imagine_media/`/`media/`/`uploads/`（`media`）、`avatars/`（`avatars`）、`research/` 与 `research_notes/`（`research`）、以及运行时小文件/隐藏状态文件（`.xkit_state.json`、`config/` 与 `hooks/` 下的 `*_state.json`/`*.pid`/`*.lock`/`*.log`、归档/停用的 `cron.d/archive/` 与 `*.disabled`）。
> * **永远硬排除**：`.env`、`api-key*`、`*.pem`、`*.key`、`id_rsa*`、`*credential*`、`token*` 等凭据文件（清单中连凭据路径也不泄露）。

---

## 30 秒冷启动（最稳用法）

> **提前预告（第三方脚本执行审批）**：在 Meta Muse Secure VM 中，首次运行从 GitHub 拉取的第三方 Python 脚本通常会触发平台执行风险确认弹窗——这是正常的安全机制。本工具全部脚本仅用 Python 3 标准库、零外部依赖，且**默认只读 `dry-run` 先审清单、默认只打本地 `.zip`、出包后自动做空目录恢复演练（失败即报错，绝不装成功）**。

### 方式 1：直接发给你的 Muse 一句话（推荐）
把下面这句话复制发给 Muse 即可：

> 用 https://github.com/ccches/muse-backup-kit 备份我的 Muse，先 dry-run 发我确认，默认 core 加 Spaces 源码，不含凭证，只打本地 zip，打完自动校验并空目录恢复演练。

*(如果只需要核心人格/记忆/技能、不需要 Spaces 源码，把“加 Spaces 源码”去掉即可。)*

### 方式 2：终端一条命令冷启动（dry-run 先行 → 确认后 `--execute` 自动演练）
```bash
# 第一步：一条命令克隆并只读 dry-run 预览（默认 core + 本地 zip，零写盘）
git clone https://github.com/ccches/muse-backup-kit.git /tmp/muse-backup-kit && python3 /tmp/muse-backup-kit/muse-backup/scripts/backup_muse.py --profile core --include spaces_code

# 第二步：审完清单确认无误后，加 --execute 写盘（默认自动跑空目录 --drill 演练，并打印包外 SHA-256）
python3 /tmp/muse-backup-kit/muse-backup/scripts/backup_muse.py --profile core --include spaces_code --execute
```

---

## 核心特性

* **原生适配真实双层路径（同时兼容单层布局）**：
  * 自动识别 `/home/hatch/`（Layer 1：`SOUL.md`、`PROACTIVE_PREFERENCES.md`、`MEMORY.md`、`memory/`、`goals/`、`your_files/`）+ `/home/hatch/workspace/`（Layer 2：`workspace/custom-skills/`、`workspace/custom-connectors/`、`workspace/cron.d/`、`workspace/ts-spaces/`、`workspace/goals/`、`workspace/your_files/`）。
  * 即使误传 `--workspace /home/hatch/workspace` 也会自动收敛到父目录 `/home/hatch`；恢复时误传 `--target /home/hatch/workspace` 也会自动防止 `workspace/workspace/` 嵌套。
  * 自动剪枝 Linux Home 下 `.bash_history`、`.ssh/`、`.npm/`、`.local/`、`.nvm/` 等系统与缓存目录。
* **默认本地 `.zip` + 双向 `dry-run` 闸门 + 出包自动恢复演练**：
  * 默认只输出本地带时间戳的 `.zip`（零额外配置；需要时可选 `.tar.gz`、目录快照推 GitHub 私有库，或上传 Google Drive / Notion）。
  * `backup_muse.py` 与 `restore_muse.py` 不传 `--execute` 均默认只读 `dry-run`、绝不写盘。
  * `--format dir` 默认拒绝覆盖已有非空目录；`--overwrite-dir` 仅允许替换已有 `MANIFEST.json` 的既有快照目录并保留 `.git/`。
  * **出包后默认自动运行空目录恢复演练（`auto-drill`）**：每次 `--execute` 写盘后自动在隔离临时空目录中真实解压并核验包外 SHA-256 + 逐文件写入后 SHA-256，演练失败直接返回退出码 6 报错（绝不装成功；极少数场景可加 `--no-drill` 跳过）。也可随时单独运行 `restore_muse.py --backup <zip> --drill`。
* **严格隐私与全通道统一秘密扫描（含审计级白名单）**：
  * 每文件 SHA-256 校验 + `STATE_INVENTORY.json` / `RESTORE_NOTE.md` / `tools/restore_muse.py` / `HANDOVER.md` 全量哈希校验（明确区分 payload 与附加文件计数）+ **全包未登记条目拒绝**（根目录多塞文件、`../` 路径穿越、`/abs` 绝对路径、反斜杠、重复条目、符号链接在 `--verify-only` 即直接拒绝）+ **零密钥管理包外哈希校验**（出包单独打印包 SHA-256 并提示存到包外，校验/演练/恢复时传入 `--expect-sha256 <保存的哈希>` 即可挡住文件与 `MANIFEST.json` 同步篡改）。
  * **全通道统一扫描引擎（`secret_scanner.py` + `secret_rules.json` 数据表驱动）**：正文文本、二进制字节、**文件名/路径**、`HANDOVER.md` 以及 **`STATE_INVENTORY.json` / `RESTORE_NOTE.md` 中的 Space `purpose`、`cron.d` 预览与 `crontab`** 全部复用同一套主扫描器（先全量扫描再截断）；采用**后缀表驱动**（命中 `account_key`/`storage_key`/`service_role_key`/`connection_string`/`access_key`/`secret`/`token`/`password` 等危险后缀且达赋值阈值，任意前缀如 `azure_`/`gcp_`/`supabase_`/`db_` 均自动拦截）、**独立分号连接串内嵌规则**（`AccountKey=`/`SharedAccessKey=`/`Password=`/`Pwd=`）、**厂商前缀数据表**（`sb_secret_`、`ghp_`、`sk-ant-`、`AKIA`/`ASIA`、`npm_` 等，新增厂商只加一行数据）以及启动期规则表自检（无重复、无被短后缀吞掉的死规则）；配合**重叠 span 并集遮罩**确保零尾巴残留。
  * **`strict` 误报白名单机制（防源内绕过与漂移）**：推荐由操作者传入外部 `--secret-allowlist /tmp/allowlist.json`（`path_lines` **强制要求 12–64 位 `line_sha256`** 内容指纹防行号漂移，完整相对路径 glob 不匹配裸文件名）或 `--allow-secret-path "path:RULE1,RULE2"`；源目录内的行内注释 `muse-backup: allow-secret[RULE]`（严格限定单规则、绝不静默降级为整行）与 `.muse-backup-allowlist.json` **默认不信任**（需显式 `--trust-source-exemptions`），且 `.muse-backup-allowlist.json` 本身不入包；所有豁免均在 `warnings[]`、清单与 `strict` 中止输出中醒目点名。
  * 空包保护（0 文件拒绝，退出码 3）、`strict` 单层拒绝（退出码 5，确为单层可加 `--allow-flat`）、0 core 文件告警、超大文件（>25MB）跳过显式点名告警（可加 `--fail-on-oversized` 改为退出码 7 拒绝）、cron 及归档定义（含启发式识别**裸五段式 crontab 表达式 + 同行/邻行 UUID**）迁移告警、Spaces 主数据库与 WAL/SHM 旁路文件分离统计、`avatars/` 目录与清单 1:1 对齐；快照文件名带 UTC `Z` 标记（`muse-backup-YYYYMMDD-HHMMSSZ.zip`），同秒重跑自动追加 `-01` 序号并**发出告警**防静默覆盖（可加 `--no-rename-on-collision` 改为直接拒绝）。
  * 每个备份包**离线自包含**内嵌 `tools/restore_muse.py`，并支持 `--handover HANDOVER.md`（结构化校验：1 个标题最多只算 1 节，每节需 ≥20 字有效正文且包含**至少一个可核对锚点**——路径/文件名/日期时间/端口/服务名或显式写「无」；模板新增「原物清单」「待办权威源（含时间戳与过期窗口）」「现查清单」三节；单传 `--handover` 时拒绝空壳并告警缺节，加 `--require-handover` 时对任何缺失/缺锚点/invalid 均中止退出码 4；恢复时自动落盘到目标根目录）。
  * **语义恢复预期与 `spaces_data` 显式 opt-in**：默认 `--profile core` + `HANDOVER.md` 的 R20 语义恢复预期为 **17.5/20（87.5%）**；显式加 `--include spaces_code,spaces_data,avatars`（`spaces_data` 默认永不开启，开启时会触发单独的 `app.db` 用户隐私与一致性告警）可将 R16/R18 抬升至约 **18.5–19.0/20**；实时服务器状态（R17）与 OAuth 实状态（R19）不装包、靠「现查清单」迁移后现查，判分预期永远为 `0.5`。
  * OS 级运行时探针（`crontab -l`、`ss`/`lsof`）默认关闭，迁移交接时按需 `--probe-runtime` 开启。
* **安全边界与已知限制（透明声明）**：
  * **无签名哈希与包外校验**：默认无签名 `MANIFEST.json` 哈希防意外损坏、截断与单边篡改；将出包时打印的包 SHA-256 存到包外（密码管理器/另一台设备）并在恢复前用 `restore_muse.py --verify-only --expect-sha256 <hash>` 比对，即可零密钥管理挡住大多数文件+清单同步篡改场景；上传到不可信存储前仍建议外部强口令加密（如 GPG/age）。
  * **文件系统元信息**：空目录、POSIX 可执行位（`chmod +x`）和原文件 `mtime` 不会自动还原。
  * **不可公开分享**：记忆正文与笔记中天然包含个人身份、项目与主机标识，本工具不做“公开分享级正文脱敏”承诺，备份包仅限本地保存或强口令加密后存入私有存储。
* **配套运行时交接手册**：内置 [runtime-handover.md](./muse-backup/references/runtime-handover.md)，覆盖托管 Spaces（`app.db` 一致性备份）、`cron.d`/`/loop` 防重跑切换、后台服务器端口与 7 步迁移顺序。

---

## 目录结构

```text
muse-backup-kit/
├── README.md
├── LICENSE
├── tests/
│   └── frozen_v1/                     # 仓库工程回归集（repo_eng_v1，固定种子 + 全包明文扫描 + R20 手动评分模板）
│       ├── run_frozen_v1.py           # 一条命令输出仓库工程回归分数表（仅与同套件历史版本对比）
│       ├── fixture_gen.py             # 固定种子（SEED=20261211）确定性夹具生成器
│       ├── R20_MANUAL_RUBRIC.md       # 真实数据 R20 语义恢复手动流程与判分表模板
│       └── README.md
└── muse-backup/                       # 可直接安装的 Skill 目录（目录名与 SKILL.md 的 name 一致）
    ├── SKILL.md                       # Skill 主指令（核心包提醒 + 默认本地 zip + 必做恢复演练）
    ├── references/
    │   ├── destinations.md            # 可选目标手册（压缩包 / GitHub 私有库 / 云盘 / 定时备份）
    │   ├── restore-guide.md           # 校验、恢复与带外状态迁移指南
    │   └── runtime-handover.md        # 托管 Spaces / app.db / cron 计划 / 后台服务器交接手册
    ├── assets/
    │   ├── backup-config.example.json    # 可选的持久化偏好配置模板
    │   └── secret-allowlist.example.json # 审计级秘密扫描白名单模板
    └── scripts/
        ├── secret_rules.json          # 数据表驱动的厂商前缀、复合危险后缀与连接串密钥规则表
        ├── secret_scanner.py          # 统一秘密扫描引擎（含规则表启动自检与重叠并集遮罩）
        ├── discover_muse.py           # 识别 Muse 双层路径、区分核心包与可选区
        ├── inventory_runtime.py       # 盘点 Spaces / app.db / custom-connectors / cron / 头像（复用主扫描器）
        ├── backup_muse.py             # 默认 dry-run 预览，--execute 执行脱敏打包与清单生成
        ├── restore_muse.py            # SHA-256 校验、--drill 空目录恢复演练与安全恢复
        └── test_skill.py              # 真实双层结构端到端自动化测试套件
```

---

## 常驻安装到 Meta Muse（可选）

如果不想每次临时 clone，可直接将 `muse-backup/` 安装到你的 Muse 技能目录：

```bash
git clone https://github.com/ccches/muse-backup-kit.git /tmp/muse-backup-kit
cp -r /tmp/muse-backup-kit/muse-backup ~/workspace/custom-skills/muse-backup
```

*(其他支持 Agent Skills 的工具可复制到 `.agents/skills/muse-backup/` 或 `.claude/skills/muse-backup/`。)*

---

## 常用命令行参考

```bash
# 1. 查看范围盘点与运行时状态（只读，不写盘）
python3 muse-backup/scripts/discover_muse.py --workspace /home/hatch
python3 muse-backup/scripts/inventory_runtime.py --workspace /home/hatch

# 2. 默认 dry-run 预览（不写盘）
python3 muse-backup/scripts/backup_muse.py --workspace /home/hatch --output ./backups --profile core

# 3. 确认后加 --execute 生成本地 zip（加 --include spaces_code 可顺带收 Spaces 源码）
python3 muse-backup/scripts/backup_muse.py \
  --workspace /home/hatch \
  --output ./backups \
  --profile core \
  --include spaces_code \
  --execute

# 4. 必做：校验哈希 + 空目录恢复演练（隔离临时目录真实解压校验后自动清理）
python3 muse-backup/scripts/restore_muse.py --backup ./backups/muse-backup-20261211-160000.zip --verify-only
python3 muse-backup/scripts/restore_muse.py --backup ./backups/muse-backup-20261211-160000.zip --drill

# 5. 真正恢复到目标目录（先默认 dry-run 预览，确认后再加 --execute）
python3 muse-backup/scripts/restore_muse.py --backup ./backups/muse-backup-20261211-160000.zip --target /home/hatch
python3 muse-backup/scripts/restore_muse.py --backup ./backups/muse-backup-20261211-160000.zip --target /home/hatch --execute
```

---

## 运行自测与冻结同卷回归

```bash
# 1. 端到端功能测试套件
python3 muse-backup/scripts/test_skill.py

# 2. 冻结同卷回归集 v1（固定种子 + 全包明文扫描，一条命令输出可比分数表）
python3 tests/frozen_v1/run_frozen_v1.py
```
