# Muse Backup Kit (`muse-backup-kit`)

一个符合开放 **Agent Skills (`SKILL.md`)** 规范、面向 **Meta Muse Secure VM 真实双层结构** 的安全备份、状态盘点与恢复工具包（`v1.3.0`）。

Meta Muse 官方的账号数据导出通常只包含对话日志与上传文件，**不包含** VM 里的 `SOUL.md`、`MEMORY.md`、`custom-skills/` 和 `cron.d/`；而直接全目录打包又容易把派生记忆索引、Spaces 的 `app.db` 甚至 `api-key` 文件混进备份包。`muse-backup-kit` 采用 **核心包默认 + 可选区按需加收 + 默认 dry-run 批准闸门 + 运行时状态盘点层** 来解决这些问题。

---

## 核心特性

* **原生适配 Meta Muse 真实双层路径（同时兼容单层布局）**：
  * 自动识别 `/home/hatch/`（Layer 1：`SOUL.md`、`MEMORY.md`、`memory/`）+ `/home/hatch/workspace/`（Layer 2：`workspace/custom-skills/`、`workspace/custom-connectors/`、`workspace/cron.d/`、`workspace/ts-spaces/`、`workspace/memory/`）双层结构并原样保留相对路径；即使传入 `--workspace /home/hatch/workspace` 也会自动收敛到父目录 `/home/hatch`，避免漏掉第一层人格与记忆，恢复时同样自动防止 `workspace/workspace/` 误嵌套。
  * **核心包（`--profile core`，默认）**：
    * `core_identity`：`SOUL.md`、`IDENTITY.md`、`USER.md`、`PROACTIVE_PREFERENCES.md`、`AGENTS.md`、`TOOLS.md`、`HEARTBEAT.md`、`BOOTSTRAP.md` 等
    * `memory`：`MEMORY.md` 与 `memory/`、`workspace/memory/`、`journal/`、`notes/` 下的人工/整理记忆（自动剥离 `memory/bank/`、`memory/derived/`、索引缓存与 `.db`/`.sqlite`）
    * `goals`：`goals/`、`workspace/goals/`
    * `user_files`：`your_files/`、`workspace/your_files/`
    * `skills`：`custom-skills/`、`workspace/custom-skills/`、`skills/`、`.agents/skills/`、`.muse/skills/`
    * `connectors`：`custom-connectors/`、`workspace/custom-connectors/`、`connectors/`
    * `automations`：`cron.d/`、`workspace/cron.d/`、`routines/`、`automations/`、`cron/`、`schedules/`、`workflows/`、`hooks/`
    * `configs`：非敏感配置文件与规则
  * **可选区（默认不收，按需 `--include` 或切换 `--profile`）**：
    * `derived_memory`：派生记忆库与索引缓存（`memory/bank/`、`workspace/memory/bank/`、`memory/derived/`、`memory/index/`、`*.faiss`、`memory.db`）
    * `spaces_code`：`ts-spaces/`、`workspace/ts-spaces/`、`spaces/` 应用源码（自动排除 `node_modules`/构建产物与数据库）
    * `spaces_data`：Spaces 运行时数据与数据库（`app.db`、`*.sqlite*`、`ts-spaces/*/data/`）
    * `workspace_files`：其他普通工作区文件
* **备份与恢复双向默认 `dry-run` 闸门 + 目录覆盖保护**：
  * `backup_muse.py` 与 `restore_muse.py` 不传 `--execute` 均只做预览、**零写盘**；
  * `--format dir` 默认拒绝覆盖任何已存在的非空目录，即使传 `--overwrite-dir` 也仅允许替换已有 `MANIFEST.json` 的既有快照目录（且保留 `.git/`），绝不误删用户目录。
* **文件系统外状态盘点层（`STATE_INVENTORY.json`）**：默认只读文件系统（OS 级 `crontab`/`ss`/`lsof` 探针默认关闭，按需 `--probe-runtime` 开启），记录 Spaces 应用与 `app.db` 位置、`cron.d`、自定义连接器、头像资产，以及恢复后需手动确认的 UI 头像/语音、OAuth Connectors、密钥与定时任务重启清单。
* **严密的安全与隐私过滤**：
  * 硬排除 `.env`、`api-key`、`api_key`、`api-key.*`、`*-api-key*`、`*.pem`、`*.key`、`id_rsa*`、`*credential*`、`secret*`、`token*` 等凭据文件（保留 `.example`/`.sample`/`.template` 模板），且 **`MANIFEST.json` 与默认清单不泄露被排除凭据的具体路径**，只记聚合数量。
  * 内联密钥扫描支持 `redact`（默认，仅在备份副本脱敏，**绝不改动源文件**）、`warn`、`strict`（发现即中止）三种模式。
* **多格式输出 & 可验证安全恢复**：
  * 支持 `.zip` / `.tar.gz` / 干净目录（适合推送到 GitHub 私有仓库保留 diff）及云盘/笔记 Connector 多目标选择。
  * 每文件 SHA-256 校验、额外文件检测、篡改检测、路径穿越防护、`--dry-run` 恢复演练、按分类选择性恢复（如 `--categories core_identity,memory`），以及覆盖前自动生成 `.muse-pre-restore-*` 安全副本。
* **零外部依赖**：全部脚本仅使用 Python 3 标准库（Python 3.8+），无需 `pip install`。

---

## 目录结构

```text
muse-backup-kit/
├── README.md
├── LICENSE
└── muse-backup/                       # 可直接安装的 Skill 目录（目录名与 SKILL.md 的 name 一致）
    ├── SKILL.md                       # Skill 主指令（核心包 + 批准闸门 + 多目标交互）
    ├── references/
    │   ├── destinations.md            # 多备份目标手册（压缩包 / GitHub 私有库 / 云盘 / 定时备份）
    │   ├── restore-guide.md           # 校验、恢复与带外状态迁移指南
    │   └── runtime-handover.md        # 托管 Spaces / app.db / cron 计划 / 后台服务器交接手册
    ├── assets/
    │   └── backup-config.example.json # 可选的持久化偏好配置模板
    └── scripts/
        ├── discover_muse.py           # 识别 Muse 真实路径、区分核心包与可选区
        ├── inventory_runtime.py       # 盘点 Spaces / app.db / cron / 服务端口 / 头像与带外状态
        ├── backup_muse.py             # 默认 dry-run 预览，--execute 执行脱敏打包与清单生成
        ├── restore_muse.py            # SHA-256 校验、防篡改/路径穿越、演练与安全恢复
        └── test_skill.py              # 覆盖真实 Muse 布局的端到端自动化测试套件
```

---

## 如何安装到 Meta Muse（或其他 Agent）

将 `muse-backup/` 整个目录复制或上传到 Muse 工作区的技能目录：
* `<muse-workspace>/custom-skills/muse-backup/` 或 `<muse-workspace>/skills/muse-backup/`（也兼容 `.agents/skills/muse-backup/`）

对话中直接说：
* 「**盘点并备份我的 Muse**」
* 「**把我的核心记忆、custom-skills 和 Spaces 源码一起备份**」
* 「**从之前的备份只恢复 SOUL.md 和 MEMORY.md**」

---

## 命令行使用示例

```bash
# 1. 盘点文件系统（核心包 + 可选区概览）与运行时状态（Spaces / cron / 服务 / 头像）
python3 muse-backup/scripts/discover_muse.py --workspace /path/to/workspace
python3 muse-backup/scripts/inventory_runtime.py --workspace /path/to/workspace

# 2. 默认 dry-run 预览（不写盘，先确认范围与安全摘要）
python3 muse-backup/scripts/backup_muse.py \
  --workspace /path/to/workspace \
  --output ./backups \
  --profile core

# 3. 确认无误后加 --execute 执行核心包备份（如要顺带收 Spaces 源码可加 --include spaces_code）
python3 muse-backup/scripts/backup_muse.py \
  --workspace /path/to/workspace \
  --output ./backups \
  --profile core \
  --format zip \
  --secret-mode redact \
  --execute

# 4. 校验备份包完整性（校验所有 payload 文件 + STATE_INVENTORY.json 的 SHA-256）
python3 muse-backup/scripts/restore_muse.py \
  --backup ./backups/muse-backup-20261211-160000.zip \
  --verify-only

# 5. 演练恢复（默认 dry-run，不写盘）& 确认后加 --execute 执行恢复
python3 muse-backup/scripts/restore_muse.py \
  --backup ./backups/muse-backup-20261211-160000.zip \
  --target /path/to/new-home

python3 muse-backup/scripts/restore_muse.py \
  --backup ./backups/muse-backup-20261211-160000.zip \
  --target /path/to/new-home \
  --execute
```

---

## 运行自测

```bash
python3 muse-backup/scripts/test_skill.py
```
