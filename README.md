# Muse Backup Kit (`muse-backup-kit`)

一个符合开放 **Agent Skills (`SKILL.md`)** 规范的 **Meta Muse 全量备份与恢复技能**。

Meta Muse 官方的账号数据导出（Data controls → Export your information）通常只包含对话日志与上传文件，**不包含** Muse Secure VM 中的实时人格配置、长期记忆和自定义技能。本 Skill 用于一键发现、脱敏、打包、校验并恢复你的完整 Muse 状态。

---

## 核心特性

* **全量分类快照**：自动识别并备份：
  * **核心人格与规则（`core_identity`）**：`SOUL.md`、`IDENTITY.md`、`USER.md`、`AGENTS.md`、`TOOLS.md`、`HEARTBEAT.md`、`BOOTSTRAP.md` 等
  * **长期与历史记忆（`memory`）**：`MEMORY.md`、`memory/`、`memories/`、`journal/`、`notes/`
  * **自定义技能（`skills`）**：`skills/`、`.agents/skills/`、`.muse/skills/`
  * **自动化与定时任务（`automations`）**：`routines/`、`automations/`、`cron/`、`workflows/`、`hooks/`
  * **配置与工作区脚本（`configs` / `workspace_files`）**：非敏感配置文件及常用脚本文档
* **多备份目标自由选择**：交互式支持多选，满足不同习惯：
  1. **压缩包下载**（`.zip` / `.tar.gz`）
  2. **GitHub 私有仓库**（自动强调私有库校验，保留完整 git diff 与版本历史）
  3. **已连接的云盘 / 笔记 Connector**（如 Google Drive、Notion 等）
  4. **指定目录快照**（如 Obsidian Vault 或本地同步盘）
* **默认安全防泄漏**：
  * 自动排除 `.env`、`*.pem`、`*.key`、`id_rsa`、`*credentials*` 等凭据文件，以及 `node_modules`、`__pycache__`、`.venv`、`.git` 等缓存目录。
  * 自动扫描文本中的内联 API Key / Token / 私钥片段，默认在备份副本中脱敏为 `[REDACTED:<TYPE>]`（**绝不修改源文件**），支持 `redact` / `warn` / `strict` 三种模式。
* **可验证的可靠恢复**：
  * 每次备份生成 `MANIFEST.json`（含全量文件 SHA-256 哈希校验、分类清单、排除与脱敏记录）和 `RESTORE_NOTE.md`。
  * 恢复脚本支持 `--verify-only`、`--dry-run`、按分类选择性恢复（如只恢复人格与记忆），以及覆盖前自动创建 `.muse-pre-restore-*` 安全副本，且内置路径穿越防护。
* **零外部依赖**：全部脚本仅使用 Python 3 标准库（Python 3.8+），无需 `pip install`，可在 Meta Muse Secure VM、Linux、macOS、Windows 直接运行。

---

## 目录结构

```text
muse-backup-kit/
├── README.md
└── muse-backup/                       # 可直接安装的 Skill 目录（目录名与 SKILL.md 的 name 一致）
    ├── SKILL.md                       # Skill 主指令文件
    ├── references/
    │   ├── destinations.md            # 各目标（压缩包 / GitHub 私有库 / 云盘 / 定时备份）操作手册
    │   └── restore-guide.md           # 校验、恢复与跨环境迁移指南
    ├── assets/
    │   └── backup-config.example.json # 可选的自定义偏好配置模板
    └── scripts/
        ├── discover_muse.py           # 自动探测 Muse 工作区并生成分类清单
        ├── backup_muse.py             # 执行全量快照、密钥扫描/脱敏与打包
        ├── restore_muse.py            # SHA-256 校验、演练与安全恢复
        └── test_skill.py              # 端到端自动化测试套件
```

---

## 如何安装到 Meta Muse（或其他 Agent）

### 方式 1：放入 Muse 工作区的 `skills/` 目录（推荐）
将本仓库中的 `muse-backup/` 整个文件夹复制或上传到你的 Muse 工作区技能目录中：
* `<muse-workspace>/skills/muse-backup/` 或 `<muse-workspace>/.agents/skills/muse-backup/`

之后直接在对话中对 Muse 说：
* 「**备份我的 Muse**」
* 「**把我的 SOUL.md、MEMORY.md 和所有 skills 打包备份**」
* 「**从之前的备份恢复我的 Muse 人格和记忆**」

### 方式 2：直接用于其他支持 Agent Skills 的工具
本 Skill 遵循开放 Agent Skills 规范，可直接复制到 Antigravity（`.agents/skills/muse-backup/`）、Claude Code（`.claude/skills/muse-backup/`）或 OpenClaw 等环境使用。

---

## 命令行直接使用示例

```bash
# 1. 探测工作区内容（只读，不修改任何文件）
python3 muse-backup/scripts/discover_muse.py

# 2. 创建带脱敏保护的 zip 备份（也支持 --format tar.gz 或 --format zip,dir）
python3 muse-backup/scripts/backup_muse.py \
  --workspace /path/to/muse-workspace \
  --output ./backups \
  --format zip \
  --secret-mode redact

# 3. 校验备份包完整性（SHA-256）
python3 muse-backup/scripts/restore_muse.py \
  --backup ./backups/muse-backup-20261211-153000.zip \
  --verify-only

# 4. 演练恢复（查看新增与覆盖清单，不写入磁盘）
python3 muse-backup/scripts/restore_muse.py \
  --backup ./backups/muse-backup-20261211-153000.zip \
  --target /path/to/new-muse-workspace \
  --dry-run

# 5. 执行恢复（可加 --categories core_identity,memory 只恢复人格与记忆）
python3 muse-backup/scripts/restore_muse.py \
  --backup ./backups/muse-backup-20261211-153000.zip \
  --target /path/to/new-muse-workspace
```

---

## 运行自测

```bash
python3 muse-backup/scripts/test_skill.py
```
