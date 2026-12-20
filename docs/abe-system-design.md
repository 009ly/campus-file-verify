# ABE 安全分发系统设计

| 项目 | 内容 |
|---|---|
| 文档版本 | v1.0 |
| 日期 | 2026-12-20 |
| 适用代码 | `campus-file-verify` 0.2.0（2026-12-20 工作树；Git 提交/标签待项目负责人完成） |
| 相关文档 | [实现计划](abe-distribution-implementation-plan.md) §4、[密码设计](abe-crypto-design.md)、[格式说明](abe-envelope-format.md)、[测试报告](abe-test-report.md) |

## 1. 架构与角色

```text
                         ┌──────────────────────────────────────┐
                         │      本地桌面应用（Tkinter）          │
                         │  MainWindow ── "ABE 安全分发" 按钮     │
                         │                 │                    │
                         │          ┌──────▼──────┐             │
                         │          │  ABE 窗口    │             │
                         │          │ AA/发送/领取 │             │
                         │          │ /设置四页签  │             │
                         │          └──────┬──────┘             │
                         │                 │ 后台工作线程          │
                         │          ┌──────▼──────┐             │
                         │          │ AbeService  │             │
                         │          └──┬───────┬──┘             │
                         │             │       │                │
                         │      ┌──────▼──┐ ┌──▼──────────┐      │
                         │      │AbeAuthority│ │密码/包模块    │      │
                         │      │(AA 操作) │ │kpabe/hybrid/  │      │
                         │      │         │ │envelope/...   │      │
                         │      └──┬───┬──┘ └──────────────┘      │
                         └─────────┼───┼─────────────────────────┘
                                   │   │
                    ┌──────────────▼┐ ┌▼───────────────┐
                    │ ABE 本地数据   │ │ 共享分发目录    │
                    │ aa/abe.sqlite  │ │ *.cfvabe 密文包 │
                    │ pk/schema/msk  │ └────────────────┘
                    │ keys/*.cfvakey │
                    └────────────────┘
```

角色（与需求增补一致）：

- **属性权威（AA）**：初始化参数，维护属性字典，核验接收者属性，签发/重签发密钥，备份/恢复；持有 msk。
- **发送者**：只使用公开参数（可在独立数据目录导入 `pk.json` 和 `schema.json`）；选择文件、条件、分发目录，产生密文包。
- **接收者**：使用自己的口令保护 `.cfvakey` 和分发目录，在独立数据目录中领取；不需要 AA 状态库或 msk。
- **分发目录/共享存储**：不可信存储，只应存 `.cfvabe` 密文包和公开文件；首版通过文件交换或共享目录离线分发。
- 原有登记/核对角色与功能保持独立；ABE 不修改 `app.db` 的表结构。

## 2. 模块职责

| 模块 | 职责 | 关键对象/函数 |
|---|---|---|
| `config.AppPaths` | 数据目录、ABE 数据目录、分发目录、数据库/密钥路径 | `ensure()`、`abe_*` 路径属性 |
| `bootstrap` | 启动装配，构造原有数据库/RSA 服务和 ABE 子应用 | `Application`、`AbeApplication`、`build_application()` |
| `abe/pairing.py` | MCL/mclbn256 加载兼容层、BN254 群/配对、HashToG1、序列化、随机源 | `g1_generator`、`pairing`、`random_nonzero_scalar` |
| `abe/schema.py` | 属性字典、属性规范化、发送条件、ANY 语义 | `AttributeSchema`、`SenderCondition`、`SenderSelection` |
| `abe/msp.py` | 单调布尔公式到 Lewko-Waters MSP；重建系数 | `PolicyNode`/`AccessPolicy`、`coefficients_for_rows` |
| `abe/kpabe.py` | 图 4 Setup/KeyGen/Enc/Dec；A2BE 选择行解密 | `setup`、`keygen`、`encrypt`、`decrypt_with_selected_rows` |
| `abe/adaptation.py` | 接收者 `own OR ANY` 身份策略、维度分支、发送条件适配 | `build_recipient_policy`、`select_decryption_rows` |
| `abe/hybrid.py` | 随机 GT 消息、HKDF、AES-GCM 清单与分块、填充、AAD | `derive_hybrid_keys`、`plan_file`、`encrypt_file_chunks` |
| `abe/envelope.py` | 公开头白名单、二进制分节、ABE 分节序列化、原子写入 | `EnvelopeHeader`、`write_envelope`、`read_header` |
| `abe/keyfiles.py` | 公钥 JSON、msk/接收者密钥文件、scrypt+AES-GCM 保护 | `save_public_key`、`save_recipient_key` |
| `abe/store.py` | `abe.sqlite` 表、设置、审计、签发记录 | `AbeStore`、`AbeSystemRecord`、`AuditEvent` |
| `abe/authority.py` | AA 系统、msk 解锁、签发/重签发、公开参数导入/导出、备份恢复 | `AbeAuthority`、`AbePublicContext` |
| `abe/service.py` | 业务发布/列表/解密；包导入导出；审计结果 | `AbeService`、`publish_package`、`decrypt_package` |
| `abe/cli.py` | 无界面 ABE 流程 | `init`、`issue`、`export-public`、`import-public`、`publish`、`list`、`decrypt` |
| `ui/abe_window.py` | 四页签 ABE 窗口、后台线程、进度、错误提示 | `AbeWindow` |
| `ui/main_window.py` | 原有登记/核对窗口和 ABE 入口 | `MainWindow._open_abe()` |

## 3. 数据模型与存储

### 3.1 路径

`AppPaths(data_dir, abe_data_dir=None, distribution_dir=None)`：

- 默认 ABE 数据目录为 `<data_dir>/abe`；
- 默认分发目录为 `<data_dir>/distribution`；
- 可用构造参数或环境变量 `CAMPUS_FILE_VERIFY_ABE_DATA_DIR`、`CAMPUS_FILE_VERIFY_DIST_DIR` 覆盖；
- 顶层程序参数：`--data-dir`、`--abe-data-dir`、`--distribution-dir`。

默认不把分发目录放入 `abe_data_dir`，避免密钥/msk 被误放到公开共享目录；程序不自动创建分发目录（用户必须选择或创建现有目录）。

### 3.2 文件

```text
<data_dir>/app.db                 原登记/核对 SQLite（不变）
<data_dir>/keys/                  原 RSA 本地签名密钥
<abe_data_dir>/abe.sqlite         ABE 系统/签发/审计/设置
<abe_data_dir>/pk.json            公钥参数（公开）
<abe_data_dir>/schema.json        属性字典（公开）
<abe_data_dir>/msk.enc            AA 主私钥（仅 AA 数据目录）
<abe_data_dir>/keys/<key_id>.cfvakey   接收者密钥文件
<distribution_dir>/<package_id>.cfvabe 密文包
```

- 发送者模式数据目录只有 `pk.json`、`schema.json`、`abe.sqlite`（审计/设置）等文件，没有 msk。
- 接收者模式只需要 `.cfvakey` 和分发目录；没有 ABE 系统/公开参数也可用。
- 备份目录复制 `abe_data_dir` 内的文件；恢复只允许在未初始化、没有公开参数的目录中执行。

### 3.3 `abe.sqlite` 表

| 表 | 字段 | 说明 |
|---|---|---|
| `abe_systems` | `id`（固定 1）、`params_id`、`schema_version`、`pk_file`、`msk_file`、`created_at` | AA 系统登记；仅 AA 数据目录存在通常的系统行 |
| `issued_keys` | `key_id`、`recipient_id`、`params_id`、`schema_version`、`attributes_digest`、`issued_at`、`status` | 只保存属性摘要，不保存属性值或密钥分量；状态 `issued`/`superseded` |
| `audit_events` | `occurred_at`、`event_type`、`package_id`、`result_category`、`error_category` | 仅允许受控事件/结果/错误类别；不含正文、属性值、口令或密钥 |
| `settings` | `key`、`value` | 本地设置（例如分发目录） |

数据库用户版本为 1；每次操作使用独立 SQLite 连接并在异常时回滚。ABE 状态库与原 `app.db` 的事务和外键互不混合。

## 4. 主要时序

### 4.1 AA 初始化与签发

```text
AA 窗口 ─▶ AbeAuthority.initialize(password, schema?)
          ├─ 检查无已有系统/文件
          ├─ kpabe.setup() → pk, msk
          ├─ 保存 schema.json、pk.json、msk.enc（口令加密）
          ├─ 写入 abe_systems
          └─ 审计 system_init
接收者签发：
AA 窗口 ─▶ AbeAuthority.issue_recipient_key(...)
          ├─ 解锁 msk（管理员口令）
          ├─ 校验接收者属性，构造 own OR ANY 身份策略
          ├─ kpabe.keygen() → SecretKey
          ├─ 生成 key_id，写加密 .cfvakey（导出路径）
          ├─ 写 issued_keys（仅属性摘要）
          └─ 审计 key_issue
```

### 4.2 发布

```text
发送者窗口 ─▶ AbeService.publish(file, condition, distribution_dir)
               ├─ 加载公开上下文（pk/schema；可来自仅公开参数模式）
               ├─ 计算文件摘要与填充计划（4 MiB 分块）
               ├─ kpabe.encrypt(pk, S, 随机 GT M)
               ├─ HKDF 派生 file_key/manifest_key
               ├─ 加密清单
               ├─ 临时包：公开头 + ABE密文 + 加密清单 + 文件分块
               ├─ fsync + os.replace
               └─ 审计 publish
```

### 4.3 领取

```text
接收者窗口 ─▶ AbeService.decrypt(package, recipient_key, output)
               ├─ 读取并校验公开头/格式长度
               ├─ 校验 params_id / schema_version
               ├─ 解析 ABE 分节，按 own/ANY 分支选行并解密 M
               ├─ 用 M 派生密钥并认证清单
               ├─ 第一遍认证所有文件块并校验原文件 SHA-256
               ├─ 第二遍写入用户选择的输出文件
               └─ 审计 decrypt（成功/失败类别）
```

### 4.4 公钥/公开参数模式

```text
AA ──export_public_key/export_schema──▶ pk.json + schema.json
发送者数据目录 ──import_public_parameters──▶ 本地 pk/schema（无 msk）
```

发送者模式中 `AbeAuthority.load_public_context()` 从公开文件构造 `AbePublicContext(system=None)`；`AbeService.publish()` 与普通发布共用密码路径。独立接收者只需自己的 `.cfvakey`；不需要公开参数文件。

### 4.5 备份/恢复

- 备份：`AbeAuthority.backup_to(destination)` 复制 AA 数据目录（含 `msk.enc`、`abe.sqlite`、`pk.json`、`schema.json`、`keys/`），拒绝在数据目录内部或非空目录备份。
- 恢复：只允许没有系统登记的目录；校验备份中数据库、pk 指纹、字典版本和 msk 存在；复制后重新加载 `AbePublicContext`，并审计 `restore`。
- 恢复不会覆盖 AA 系统或公开参数模式目录；包含其他文件的目录会被拒绝。

### 4.6 密文包导入/导出

- 导入：读取/校验源公开头和文件总长度；目标固定为 `<package_id>.cfvabe`；通过临时文件复制、`fsync` 和 `os.replace` 原子入库；拒绝覆盖已有同包 ID 文件。
- 导出：校验源包后复制到用户选择的文件；拒绝覆盖；UI 默认文件名为 `<package_id>.cfvabe`。
- 同名源/目标（已经在分发目录中）按不复制返回；任何临时文件失败都会清理。包导入/导出属于文件管理操作，不替代 FR-17 规定的初始化/签发/发布/列表/解密审计事件。

## 5. 线程与界面模型

- 主窗口只负责原有登记/核对和打开 ABE 窗口；ABE 使用独立 Toplevel，不修改主窗口布局/数据库。
- ABE 窗口是单后台工作线程模型：同一时间只允许一个耗时操作（发布/解密/签发/导入/备份等）；按钮在操作期间禁用，进度通过 `queue.Queue` 和 `Tk.after` 回到主线程。
- worker 不调用 Tk 控件；文件路径、条件、密钥口令等输入在主线程快照后传入 worker。MCL 调用不并发，从而避免在多个线程中初始化/使用同一后端。
- 加密/解密/列表使用进度回调；失败和操作完成后主线程清理 busy 状态、恢复按钮、进度条归零。
- 关闭 ABE 窗口时：若操作进行中拒绝关闭；否则清空管理员口令、密钥导入口令、接收者密钥引用等内存状态后销毁 Toplevel。关闭窗口不影响主窗口。
- 页签内容使用纵向滚动条，适配多属性维度和较高 DPI；窗口默认 1280×900。

## 6. 错误处理

异常层次：`AppError`（项目用户错误）→ `ABEError` → 具体 `ABEValidationError`/`ABEFileError`/`ABEAuthorityError`/`ABEEnvelopeError`/`ABEHybridError`/`ABEDecryptError` 等。

| 场景 | 处理 |
|---|---|
| 公开头/版本/参数不匹配 | 安全拒绝；不输出文件；不显示策略值 |
| 属性不满足/密文损坏 | 业务层统一提示 `"无法解密，可能属性不满足或密文损坏。"` |
| 密钥口令错误/篡改 | 密钥文件统一拒绝，不泄露明文或区分细节 |
| 目录不存在/写失败/磁盘失败 | 可读的 ABE 文件/权限错误；临时文件清理，不留下有效半包 |
| 审计保存失败 | 操作结果保留，返回 `audit_saved=False`/警告；不掩盖主体结果 |
| UI 意外异常 | 主线程显示通用错误；异常堆栈仅输出到 stderr 供开发诊断，不把 traceback 展示给普通用户 |
| CLI 错误 | 返回非零退出码，stderr 简明错误信息 |

安全相关错误不包含明文文件、属性值、密钥分量、口令、msk；审计只保存类别和包 ID。

## 7. 性能设计

- 文件按 4 MiB 分块读写；SHA-256、HKDF、AES-GCM 和 ABE 数据处理都不一次性载入整个文件；
- 文件按 KB/MB 桶填充，减少精确大小泄漏；超过 64 MiB 文件按 64 MiB 向上取整；
- ABE 群运算经 `mclbn256`；文件加密/解密和 scrypt 使用 `cryptography` 的本地实现；
- 接收者/发送者独立数据目录不要求 AA 系统，减少不必要加载；列表仅读公开头，不解密包内容；
- 性能测量和原始样本见 [性能 JSON](abe-performance-results.json) 与 [测试报告](abe-test-report.md)。

## 8. 与现有系统集成

- `bootstrap.build_application()` 同时构造原 `Application` 服务和 `AbeApplication`；`Application.abe` 包含 `paths/store/authority/service`；
- `MainWindow` 右上角新增“ABE 安全分发”按钮；`MainWindow._open_abe()` 只在用户打开时惰性导入/创建 ABE 窗口，单实例复用；
- 原 `app.db`、RSA 密钥、登记/核对/日志服务未改动；ABE 扩展失败不影响原数据库事务；
- 依赖仍为 `cryptography`、`mclbn256` 和 `pytest`，没有引入 Flask/网络依赖；详见 `requirements.txt`、`requirements.lock` 和 `THIRD_PARTY_NOTICES.md`。

## 9. 部署与运行模式

| 模式 | 启动方式 | 数据目录要求 |
|---|---|---|
| AA | `python -m campus_file_verify --data-dir <dir> --distribution-dir <dist>` | 有 AA 系统（`abe_systems`、msk） |
| 发送者 | 同上，指定发送者数据目录 | 只有 `pk.json`+`schema.json` 或来自 AA 的本机上下文；无 msk |
| 接收者 | 同上，指定接收者数据目录 | 密钥文件可在任意本地目录导入；无需 ABE 系统 |
| 演示 | `python scripts/prepare_abe_demo.py` 后打开 `demo-data/aa` 等 | 演示数据含公开演示口令，禁止用于真实机密 |

真实多用户时应使用不同 Windows 账户/设备，并设置 ABE 数据目录和备份的 ACL；共享分发目录只读/有限写入。课程中不同 `--data-dir` 只是功能演示，不构成操作系统级隔离。

## 10. 已知设计限制

- 条件合取、无动态撤销、无发送者认证、无完整策略隐藏；详见 [威胁模型](abe-threat-model.md) 和 [密码设计](abe-crypto-design.md)；
- 属性字典版本有版本号但没有动态迁移/删除 UI；
- 无后台操作取消；高 DPI 下长表格字段仍建议调整列宽/窗口；
- 备份只覆盖 ABE 数据目录，不含用户选择的共享分发目录；分发目录内的密文包按用户需要另行备份；
- 公开参数文件本身没有 AA 证书/签名；发送者需通过可信方式获得并核对指纹。

---

**文档结束。** 代码/测试对应实现版本见首页；用户操作说明见 [abe-user-guide.md](abe-user-guide.md)。
