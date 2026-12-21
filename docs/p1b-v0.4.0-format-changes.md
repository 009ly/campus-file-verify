# 0.4.0 数据库与文件格式变更

本说明对应 0.4.0（分支 `feat/p1b-v0.4.0`），只记录实际实现的格式和兼容边界，不把计划或人工待办写成已完成事实。

## 1. 顶层数据库 `app.db`

- `SCHEMA_VERSION` 从 1 升到 **2**。
- 保留原有 `key_records`、`registrations`、`verification_logs` 表、约束、索引和数据。
- 新增：

```sql
CREATE TABLE documents (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    title     TEXT NOT NULL CHECK (length(trim(title)) > 0),
    path_key  TEXT NOT NULL UNIQUE CHECK (length(trim(path_key)) > 0),
    created_at TEXT NOT NULL
);

CREATE TABLE document_versions (
    id                        INTEGER PRIMARY KEY AUTOINCREMENT,
    document_id               INTEGER NOT NULL REFERENCES documents(id) ON DELETE RESTRICT,
    version_number            INTEGER NOT NULL CHECK (version_number > 0),
    registration_id           INTEGER NOT NULL UNIQUE REFERENCES registrations(id) ON DELETE RESTRICT,
    note                      TEXT NOT NULL DEFAULT '',
    created_at                TEXT NOT NULL,
    origin                    TEXT NOT NULL CHECK (origin IN ('registered', 'restored')),
    restored_from_version_id  INTEGER REFERENCES document_versions(id) ON DELETE RESTRICT,
    UNIQUE (document_id, version_number)
);
```

- `path_key` 通过 `file_path_key()` 生成：使用 `expanduser`、`resolve(strict=False)`、`normpath`，并在 Windows 上执行 `normcase`。只用于本地归并，不进入公开密文包。
- v1→v2 迁移在一个事务内遍历尚无版本记录的登记，按 `path_key` 归并到逻辑文件并生成顺序版本；说明为 `0.3.0 历史登记`，来源为 `registered`。旧登记没有历史快照，不伪造内容。
- 新登记在同一事务中写入 `registrations` 和 `document_versions`；恢复版本时来源为 `restored` 并记录来源版本外键。恢复目标必须不存在；写入失败时清理新恢复出的目标文件。
- 版本说明最多 1000 个字符。

## 2. ABE 数据库 `abe.sqlite`

- `ABE_DB_VERSION` 从 2 升到 **3**。
- `trusted_signers.role` 新增 `recipient`（接收者签收公钥）；v2→v3 迁移在事务中重建该表的 CHECK 约束，保留既有 AA/发送者信任记录。
- `distribution_history` 新增：
  - `sender_key_id TEXT NOT NULL DEFAULT ''`
  - `file_sha256 TEXT NOT NULL DEFAULT ''`
  - 供接收者回执与本地发件记录交叉核对；0.3.0 历史行的两列为空，导入旧回执时只能报告“未完成元数据核对”，不会伪造已核对状态。
  - 新增按 `package_id` 的历史索引。
- 新增 `package_receipts`，仅保存已通过验证的接收者回执：

```sql
CREATE TABLE package_receipts (
    receipt_id          TEXT PRIMARY KEY,
    package_id          TEXT NOT NULL,
    file_sha256         TEXT NOT NULL,
    sender_key_id       TEXT NOT NULL,
    recipient_key_id    TEXT NOT NULL,
    result              TEXT NOT NULL CHECK (result IN ('received')),
    declared_at         TEXT NOT NULL,
    imported_at         TEXT NOT NULL,
    receipt_sha256      TEXT NOT NULL,
    signature_algorithm TEXT NOT NULL,
    signature           TEXT NOT NULL,
    receipt_json        TEXT NOT NULL
);
```

- 去重键为 `receipt_id` 和 `receipt_sha256`：完全相同的回执按重复导入处理；同一 `receipt_id` 但内容不同的回执按冲突拒绝。
- 审计事件新增回执签发/导入类别和对应的受限错误类别；不保存接收者真实身份、口令、私钥或文件内容。

## 3. 加密历史快照 `.cfvsnap`

- 位置：`data/snapshots/<digest[:2]>/<digest>.cfvsnap`；快照密钥位于 `data/keys/snapshot-vault.json`，由 OS 保管库保护（Windows DPAPI；开发/测试环境为明确标注的文件回退）。
- 分块加密：AES-256-GCM，固定默认块大小 4 MiB；支持空文件，逐块读取，不把整个文件载入内存。
- 头部（大端序）：

| 字段 | 长度 | 说明 |
|---|---:|---|
| `magic` | 8 | `CFVSNAP\0` |
| `version` | 1 | 当前为 1 |
| `chunk_size` | 4 | 块大小，读取时限制在 64 KiB～64 MiB |
| `prefix` | 8 | 每个快照随机的 nonce 前缀 |
| `plaintext_size` | 8 | 明文总字节数 |

- 第 `i` 块（从 0 开始）：
  - `nonce = prefix || u32_be(i)`
  - `aad = header || u32_be(i)`
  - 密文为“明文块 + 16 字节 GCM 标签”
- 文件长度必须严格等于 `头部长度 + 明文大小 + 16 * 块数`；头部不合法、短读、标签失败、尾随数据、解密后摘要与内容寻址摘要不一致均拒绝。
- 同一摘要的快照已存在时，写入前先完整验证；损坏的既有快照不会被自动覆盖。
- 只保存摘要/元数据不能恢复内容；本实现保存真正的加密数据。

## 4. 数字签收回执 `.cfvreceipt`

- 严格规范 JSON（UTF-8、键排序、紧凑分隔符、未知字段拒绝），最大 64 KiB。
- 顶层字段：`format`、`version`、`receipt_id`、`package_id`、`file_sha256`、`sender_key_id`、`recipient_key_id`、`result`、`declared_at`、`signature`。
- 常量：格式 `cfv-receipt`、版本 1、结果仅 `received`、签名算法 `RSA-PSS-SHA256`、签名域 `cfv-abe/v1/receipt`。
- `signature` 对象：`algorithm`、`key_id`、`value`；`key_id` 必须等于 `recipient_key_id`。签名覆盖规范签名载荷（域分离 + 上述声明字段），不嵌入签名公钥。
- 回执只能由成功解密的 v2 发送者签名包生成；生成不自动交付。发送者导入时还需本地发件记录、接收者可信公钥及签名验证。

## 5. 独立离线验证凭证 `.cfvverify`

- 严格规范 JSON，最大 64 KiB；格式 `cfv-verification-credential`，版本 1，签名域 `cfv/v1/file-verification-credential`，签名算法 `RSA-PSS-SHA256`。
- 顶层字段：`format`、`version`、`credential_id`、`created_at`、`file_name`、`file_size`、`file_sha256`、`signer_key_id`、`signature`。
- `signature` 对象同样只有 `algorithm`、`key_id`、`value`；不嵌入公钥。`file_name` 必须通过显示名校验（NFC、无路径分隔符/控制字符、长度限制）。
- 验证者必须独立提供可信 RSA 公钥 PEM；程序先核对公钥指纹与 `signer_key_id` 一致，再验签，然后单独比较目标文件大小/SHA-256。`created_at` 是声明值，不表示可信时间戳。

## 6. 文件格式与兼容摘要

| 对象 | 0.4.0 变化 | 向后兼容 |
|---|---|---|
| `app.db` | `user_version=2`，新增逻辑文件/版本表 | 自动迁移 0.3.0 登记；旧程序读取 2 可能拒绝 |
| `abe.sqlite` | `user_version=3`，recipient 角色、回执表、历史列 | 自动迁移 0.3.0 ABE 数据；旧程序读取 3 可能拒绝 |
| `.cfvabe` | 未改变 v1/v2 格式 | 旧 v1/v2 密文包仍可读取/验证 |
| `.cfvakey` / msk | 未改变 | 旧接收者密钥仍可用 |
| `.cfvsnap` | 新增 | 仅 0.4.0 生成/读取 |
| `.cfvreceipt` | 新增 | 仅 0.4.0 生成/读取 |
| `.cfvverify` | 新增 | 仅 0.4.0 生成/读取 |
| 公开参数字典/清单 | 未改变 | 旧导入流程保留；旧版仍显示为旧版未认证 |

升级前应退出程序并复制完整数据目录（含数据库、`keys/`、`snapshots/`、`abe/`）；DPAPI 保管库与 Windows 用户/机器绑定，跨用户或机器不能只靠复制文件恢复。
