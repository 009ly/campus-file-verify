# ABE 安全分发测试计划

| 项目 | 内容 |
|---|---|
| 文档版本 | v1.0 |
| 日期 | 2026-12-20 |
| 适用代码 | `campus-file-verify` 0.2.0（2026-12-20 工作树；Git 提交/标签待项目负责人完成） |
| 依据 | [ABE 安全分发实现计划](abe-distribution-implementation-plan.md) §7–§8、[需求增补](abe-requirements-addendum.md) |
| 执行结果 | [测试报告](abe-test-report.md)、[缺陷清单](abe-defect-list.md)、[性能 JSON](abe-performance-results.json) |

## 1. 测试目标与范围

验证 FABESA 图 4 KP-ABE 适配层及安全分发业务在功能、隐私、完整性和性能上符合已接受的默认设定：

- 合格接收者可恢复原文件，不合格者、篡改包、错参数/错版本、损坏密钥不能得到文件；
- 公开面只有文件名、受限属性名称和必要协议字段；
- AA、接收者密钥、审计、备份恢复和发送者/接收者独立数据目录可工作；
- ABE 与原登记/核对功能共存，原功能无回归；
- 性能达到计划 §7.7 目标并记录测试方法；
- 明确区分“自动化测试验证的实现性质”和“依赖论文证明的 IND-CPA/匿名性假设”。

不在本计划内验证：论文安全性证明的形式化复核、终端被攻破、真实多用户操作系统隔离、在线服务端/账号系统（首版不支持）。

## 2. 测试级别与测试代码

| 级别 | 内容 | 主要文件 |
|---|---|---|
| 单元测试 | 配对、HashToG1、序列化、属性字典、MSP、图 4、混合加密/包格式、密钥文件、适配 | `tests/abe/test_pairing.py`、`test_schema.py`、`test_msp.py`、`test_kpabe.py`、`test_adaptation.py`、`test_hybrid_envelope.py`、`test_keyfiles_authority.py` |
| 集成测试 | AA→签发→发布→列表→解密、矩阵、篡改、重启、备份恢复、发送者/接收者独立数据目录、CLI | `tests/abe/test_service_integration.py`、`test_service_authority.py`、`test_cli.py` |
| 安全测试 | 无匹配属性、朴素密钥拼接、公开面泄漏扫描、统一错误、解析边界、临时文件、密钥保护 | `tests/abe/test_security_audit.py` 及既有负例测试 |
| 界面测试 | 主窗口入口、四页签、后台线程完整流程、发布条件预览、公开列表字段、导入/导出密文包、发送者模式、公开参数导入、失败复位 | `tests/test_ui_smoke.py` |
| 性能测试 | ABE 原语、A2BE 适配解密、10 MiB 服务层发布/解密、100 MiB 峰值内存 | `scripts/benchmark_abe.py`；结果 [abe-performance-results.json](abe-performance-results.json) |
| 回归测试 | 原 FR-01～FR-07、界面和数据库 | `tests/test_crypto.py`、`test_database.py`、`test_services.py`、`test_ui_smoke.py`（原用例） |
| 交付/复现测试 | requirements 文件在中文 Windows 上可被 pip 读取；锁定依赖在干净 venv 可安装 | `tests/test_packaging.py`、干净环境执行记录（见测试报告） |

测试原则：密码核心不依赖 Tkinter 或数据库；生产随机源使用 `secrets`，固定随机源仅通过测试注入；所有测试使用临时目录，不使用真实个人数据；公共表/日志/界面列表做泄漏扫描。

## 3. 测试环境与依赖

- 目标环境：Windows 11（当前测试机 Windows 11 10.0.26200），64 位；
- Python 3.12.3，Tkinter 8.6，SQLite 3；
- `cryptography==51.0.1`、`mclbn256==1.3.5`、`pytest==9.2.0`；精确传递依赖见 `requirements.lock`；
- 干净环境验证：新建 venv，执行 `python -m pip install -r requirements.lock`；
- 界面截图：在 Windows 桌面会话中生成，使用带 Pillow 的辅助解释器抓取窗口外框；Pillow 不是应用运行依赖。

## 4. 测试数据

### 4.1 属性矩阵

默认属性字典（版本 1）为 学校、学院、培养阶段、专业。A/B/C 的属性为：

| 接收者 | 学校 | 学院 | 培养阶段 | 专业 |
|---|---|---|---|---|
| A | JNU | 计算机学院 | 研究生 | 密码学 |
| B | JNU | 计算机学院 | 研究生 | 软件工程 |
| C | JNU | 计算机学院 | 本科 | 密码学 |

发送条件矩阵：

| 条件 | 学校 | 学院 | 培养阶段 | 专业 | 预期 A | 预期 B | 预期 C |
|---|---|---|---|---|---|---|---|
| 条件 1 | JNU | 计算机学院 | 研究生 | 不限 | 成功 | 成功 | 失败 |
| 条件 2 | JNU | 计算机学院 | 研究生 | 密码学 | 成功 | 失败 | 失败 |
| 条件 3 | JNU | 网络空间安全学院 | 不限 | 不限 | 失败 | 失败 | 失败 |

### 4.2 测试数据约束

- 文件内容使用唯一标记字符串，便于扫描公开头、包体、界面列表、审计日志和密钥文件；
- 使用空文件、1 字节、跨块边界、10 MiB 等边界文件；
- 使用临时输出路径，验证失败不产生文件、不覆盖既有目标；
- 演示数据由 `scripts/prepare_abe_demo.py` 生成到项目根目录 `demo-data/`，仅用于课堂演示；
- 单元测试可使用注入随机源复现结果；生产路径测试不注入可预测随机源。

## 5. 测试用例映射

### 5.1 单元测试（计划 §7.3）

| 编号 | 测试内容 | 实际测试位置 |
|---|---|---|
| UT-PAIR-01 | 群运算、双线性、非退化 | `tests/abe/test_pairing.py` |
| UT-PAIR-02 | G1/G2/GT/标量序列化、非法长度/点 | `test_pairing.py`、`test_hybrid_envelope.py` |
| UT-PAIR-03 | HashToG1 确定性、域分离 | `test_pairing.py`、`test_kpabe.py` |
| UT-PAIR-04 | MCL 加载、重复初始化、缺失/错误版本、临时目录兼容 | `test_pairing.py`（loader/version/temp-dir 用例） |
| UT-MSP-01 | AND/OR/嵌套公式与重建系数 | `test_msp.py` |
| UT-MSP-02 | 接收者策略构造与非法输入 | `test_adaptation.py` |
| UT-KP-01 | Setup/KeyGen、随机性与序列化 | `test_kpabe.py` |
| UT-KP-02 | Enc/Dec、匹配/不匹配、多接收者 | `test_kpabe.py`、`test_service_integration.py` |
| UT-KP-03 | 篡改密文分量、错类型 | `test_kpabe.py`、`test_service_integration.py` |
| UT-ADAPT-01 | 发送条件映射为 S/ANY、A/B/C 矩阵 | `test_adaptation.py` |
| UT-ADAPT-02 | 公开字段白名单、受限名称 | `test_adaptation.py`、`test_security_audit.py` |
| UT-ADAPT-03 | own/ANY 解密分支选择 | `test_adaptation.py` |
| UT-HYB-01 | HKDF 域分离、包 ID/消息变化 | `test_hybrid_envelope.py` |
| UT-HYB-02 | 空/1 字节/块边界/填充/多块往返 | `test_hybrid_envelope.py`、`test_service_integration.py` |
| UT-HYB-03 | 改块、换序、截断、AAD 失败 | `test_hybrid_envelope.py`、`test_service_integration.py` |
| UT-ENV-01 | 包结构、节越界/头过大/未知版本 | `test_hybrid_envelope.py`、`test_service_integration.py` |
| UT-KEY-01 | 密钥文件口令、篡改、msk 与接收者密钥分离 | `test_keyfiles_authority.py`、`test_security_audit.py` |
| UT-AUTH-01 | AA setup、签发、重签发、公开参数 | `test_keyfiles_authority.py`、`test_service_authority.py` |
| UT-LOG-01 | 审计字段、结果/错误类别、无敏感信息 | `test_keyfiles_authority.py`、`test_service_authority.py`、`test_security_audit.py` |

### 5.2 集成测试（计划 §7.4）

| 编号 | 场景 | 自动化覆盖 |
|---|---|---|
| IT-ABE-01 | AA→签发 A/B/C→发布→列表→解密 | `test_service_authority.py::test_full_authority_service_flow_and_audit`；UI 全流程测试 |
| IT-ABE-02 | 条件矩阵 | `test_service_integration.py::test_abc_full_envelope_matrix`；`test_adaptation.py` |
| IT-ABE-03 | 同一密文多合法接收者 | 条件 1 下 A/B 均可解密 |
| IT-ABE-04 | 不合格接收者失败、提示统一 | 多个矩阵/篡改用例 |
| IT-ABE-05 | 篡改头/ABE/清单/文件块 | `test_tampered_header_manifest_abe_and_file_chunks_are_rejected` |
| IT-ABE-06 | 发布失败无半包/临时文件 | `test_publish_failure_leaves_no_valid_or_temporary_package`、包导入导出失败清理测试 |
| IT-ABE-07 | 重启、备份、恢复后可用 | `test_restart_reloads_persisted_system_and_decrypts_package`、`test_backup_restore_then_decrypt_original_package` |
| IT-ABE-08 | 原功能回归 | 原 38 项测试和全量回归 |
| IT-ABE-09 | 中文文件名、空/1 字节、10 MiB | `test_unicode_filename_roundtrip`、边界文件测试 |
| IT-ABE-10 | ABE 窗口独立、不影响主窗口 | UI 测试关闭 ABE 后主窗口仍在；全量回归 |
| IT-ABE-11 | 独立接收者数据目录 | `test_recipient_only_data_dir_can_list_and_decrypt` |
| IT-ABE-12 | 独立发送者（仅公开参数） | `test_sender_only_data_dir_imports_public_parameters_and_publishes`；UI 发送者模式测试 |
| IT-ABE-13 | 密文包导入/导出与不覆盖 | `test_package_import_export_roundtrip_and_no_overwrite`；UI 全流程测试扩展 |
| IT-ABE-14 | 公开参数导出/导入 | `test_cli_export_import_public_parameters_and_sender_only_publish`、UI 导入公开参数测试 |
| IT-ABE-15 | 同文件重复加密 | `test_same_file_reencrypted_produces_different_package_bytes`；两次发布均可解密 |
| IT-ABE-16 | 丢失 msk 后的签发/解密 | `test_lost_msk_prevents_issuance_but_existing_key_still_decrypts` |

### 5.3 界面测试（计划 §7.5）

| 编号 | 界面场景 | 覆盖 |
|---|---|---|
| UI-01 | 主窗口“ABE 安全分发”入口和四个页签 | `test_main_window_opens_abe_window_with_four_tabs` |
| UI-02 | 初始化后状态、属性控件、签发记录、公开列表列 | `test_abe_initialized_window_builds_controls_and_public_list_columns` |
| UI-03 | 后台完整流程：初始化→签发→发布→列表→导出→解密→导入 | `test_abe_window_full_background_workflow` |
| UI-04 | 仅公开参数发送者模式 | `test_abe_window_public_only_sender_mode` |
| UI-05 | 通过界面导入公开参数 | `test_abe_window_imports_public_parameters_for_sender_mode` |
| UI-06 | 后台任务失败后状态/按钮/进度复位 | `test_abe_window_failure_resets_busy_and_controls` |
| UI-07 | 公开列表不显示属性值/保密字段 | UI 列表列检查；安全扫描测试 |
| UI-08 | 关闭 ABE 窗口不影响主窗口；敏感内存清理 | 主窗口测试；`AbeWindow._on_close` 清除口令和密钥引用 |
| UI-09 | 界面截图 | [截图目录](screenshots/)；用于手册、演示和 PPT |
| UI-10 | 用户手册独立实测 | 待项目负责人组织非开发人员执行；记录表见用户手册 |

### 5.4 安全测试（计划 §7.6）

| 编号 | 检查 | 证据 |
|---|---|---|
| ST-ABE-01 | 无匹配属性不能解密 | A/B/C 矩阵、缺属性、错误接收者测试 |
| ST-ABE-02 | 合谋/跨密钥拼接 | `test_security_audit.py` 中 B/C 缺失维度行拼接尝试；正式合谋安全性依赖论文安全证明，测试只覆盖朴素拼接 |
| ST-ABE-03 | 公开信息泄漏 | 公开头/完整包/审计库/接收者密钥文件/界面列表扫描；`test_public_header_package_audit_db_and_key_file_do_not_leak_private_data` |
| ST-ABE-04 | 密钥保护 | 错误口令/篡改/头与载荷不匹配、msk 标记与标量不出现于接收者密钥文件、分发目录无私钥 |
| ST-ABE-05 | 判定预言机 | 不匹配与篡改统一错误文本：`test_wrong_attributes_and_tampered_ciphertext_have_same_public_error` |
| ST-ABE-06 | 解析健壮性 | 魔数/长度/头上限/分节/ABE 群元素/清单/分块校验；超大分节声明、路径式文件名拒绝 |
| ST-ABE-07 | 临时文件 | 发布临时包、导入/导出临时文件清理；解密失败无输出文件 |
| ST-ABE-08 | 权限与备份 | 分发目录只含 `.cfvabe`；密钥目录分离；备份恢复测试；Windows ACL/共享只读由人工检查确认 |
| ST-ABE-09 | 代码走查 | CSPRNG 使用、无危险执行 API、CLI/界面错误处理、审计不写秘密、版本校验（MCL 版本 guard 与套件版本） |
| ST-ABE-10 | 依赖与许可 | `requirements.lock`、`THIRD_PARTY_NOTICES.md`、`pip check`、干净 venv 安装；MCL/mclbn256 许可记录 |

### 5.5 性能测试（计划 §7.7）

| 编号 | 指标 | 规模 | 目标 |
|---|---|---|---|
| PT-ABE-01 | ABE Setup | BN254，一次 | ≤ 0.5 s |
| PT-ABE-02 | KeyGen | 4 维、约 8 行策略 | ≤ 0.2 s |
| PT-ABE-03 | ABE Enc | 4 个属性维度 | ≤ 0.2 s |
| PT-ABE-04 | ABE Dec（原语/A2BE 适配） | 4 维、约 8 行策略 | ≤ 0.2 s |
| PT-ABE-05 | 10 MiB 服务层发布/加密 | ABE+AES-GCM+审计 | ≤ 1.5 s |
| PT-ABE-06 | 10 MiB 服务层解密 | ABE+AES-GCM+两遍验证 | ≤ 1.5 s |
| PT-ABE-07 | 100 MiB 流式文件峰值内存 | Python tracemalloc | ≤ 64 MiB |
| PT-ABE-08 | UI 交互响应 | 后台线程 | 操作期间事件循环可刷新；完成/失败状态复位 |

### 5.6 验收测试（计划 §7.8）

验收项与§7.8的 12 条一一对应；记录见 [测试报告](abe-test-report.md) 的验收矩阵和 [验收检查表](abe-acceptance-checklist.md)。其中“用户手册由未参与开发的人实测”和“最终 Git 提交/标签/课程演示录制”属于项目负责人执行项，见 [阶段 7–8 用户待办](../阶段7-8_用户待办事项.md)。

## 6. 执行方式

```powershell
# 开发/验收环境
.\.venv\Scripts\python.exe -m pytest -q

# 仅 ABE 自动化
.\.venv\Scripts\python.exe -m pytest tests\abe tests\test_ui_smoke.py tests\test_packaging.py -q

# 性能基准
.\.venv\Scripts\python.exe scripts\benchmark_abe.py --iterations 5 --memory-mib 100 `
  --json docs\abe-performance-results.json

# 生成演示数据和截图
.\.venv\Scripts\python.exe scripts\prepare_abe_demo.py
.\.venv\Scripts\python.exe scripts\capture_abe_screenshots.py --capture-python <带Pillow的python>
```

## 7. 准入/退出准则

**准入**：依赖安装成功；测试数据/临时目录可用；无未处理的阻断性环境问题（如 MCL 无法加载）。

**退出**：
- 所有自动化用例通过；失败/跳过有明确原因；
- §7.8 的验收矩阵全部有结论；人工项目有执行人记录；
- 安全扫描无高优先级问题；低优先级残余风险写入威胁模型/限制；
- 性能目标有 5 次原始样本、中位数、机器信息和方法；
- 缺陷修复后完成相关模块回归和至少一次完整回归；
- 文档与代码版本、格式说明、测试结果一致。

## 8. 缺陷管理与报告

- 缺陷编号、发现阶段、输入、预期、实际、严重程度（阻断/高/中/低）、影响范围、修复、复测；
- 先写复现测试，再修复；修复后运行相关模块测试和完整回归；
- 测试报告记录环境、依赖、测试数量、失败/跳过、性能、未解决问题和遗留风险；
- 明确说明：IND-CPA/匿名性来自 FABESA 论文的证明；本项目测试验证实现和业务安全性质，不替代形式化证明。

## 9. 进度与角色

| 阶段 | 主要工作 | 负责人 |
|---|---|---|
| 7 | 安全/性能/回归完成，报告和缺陷清单 | 开发/测试（本仓库自动化） |
| 8 | 用户手册、SRS 增补、设计/威胁模型、演示材料、最终检查 | 开发/文档；**非开发用户实测、Git 提交/标签、最终提交由项目负责人完成** |
