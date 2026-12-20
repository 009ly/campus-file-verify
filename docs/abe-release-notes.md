# 版本说明（ABE 阶段 0–8）

| 项目 | 内容 |
|---|---|
| 版本 | `campus-file-verify` 0.2.0（ABE 阶段 0–8 自动化/文档完成版） |
| 日期 | 2026-12-20 |
| 适用代码 | 2026-12-20 工作树；Git HEAD `c8baf5e` + 未提交代码（版本标签待项目负责人完成，建议 `v0.2.0-abe`） |
| 测试 | 项目 venv：221 passed；干净 venv：221 passed；0 failed、0 skipped |
| 详细记录 | [测试报告](abe-test-report.md)、[验收检查表](abe-acceptance-checklist.md)、[缺陷清单](abe-defect-list.md)、[性能 JSON](abe-performance-results.json) |

## 1. 新增功能（阶段 0–6）

- FABESA 图 4 KP-ABE：Setup/KeyGen/Enc/Dec、Lewko-Waters MSP、BN254 Type-III 配对适配（mclbn256 1.3.5）。
- A2BE 适配：接收者策略 `AND_d(d=own OR d=ANY)`；发送条件每维度“具体值/不限”；公开受限属性名称，隐藏属性值。
- ABE + AES-256-GCM 混合密文包：随机 GT 消息、HKDF-SHA256、4 MiB 分块、填充桶、公开头 AAD、原子发布、`.cfvabe` 格式。
- AA 密钥/参数管理：scrypt+AES-256-GCM 保护的 msk、接收者密钥文件、初始化、签发/重签发、审计、备份恢复；无 msk 的独立发送者模式；独立接收者模式。
- Tkinter ABE 窗口（属性权威、加密发布、领取解密、设置/帮助），后台线程/队列/进度、统一错误提示、只读审计；CLI；主窗口独立入口。
- 原有登记/核对功能、`app.db` 和 RSA 签名流程保持。

## 2. 阶段 7 完成内容

- **FR-16 密文包管理**：新增 `AbeService.import_package`/`export_package` 和文件级原子复制 API；领取页新增“导入密文包…”“导出所选…”；不覆盖、校验后复制、失败清理临时文件。
- **安全测试**：跨接收者密钥行拼接失败、错误文本统一、公开头/完整包/审计库/密钥文件/UI 列表敏感信息扫描、超大分节和路径式文件名拒绝。
- **健壮性/交付测试**：重启、备份恢复后继续签发、丢失 msk 后旧密钥仍可解密但不能签发、独立发送者/接收者、公开参数导入、包导入导出、同文件重复加密不同密文、MCL 加载/版本/临时目录、requirements 编码、UI 失败复位。
- **性能**：5 次采样基准脚本，记录机器信息和原始样本。
- **修复 5 个缺陷**：requirements 编码（高）、MCL 版本/加载健壮性（中）、FR-16 导入导出缺失（高）、ABE 界面垂直裁剪（高）、高 DPI 长字段显示（低）。

## 3. 阶段 8 文档与演示交付

- 需求增补（FR-08～FR-19、NFR-04～NFR-08）、需求追踪矩阵、最终验收检查表；
- 密码设计、系统设计、密文包格式、威胁模型；
- 用户手册、独立实测记录表、演示脚本、演示数据（`demo-data/`）、6 张截图、PPT；
- README、计划 §6.3、需求修改说明、requirements 编码、第三方许可说明更新；
- 用户待办清单（工作区负责人/非开发人员的最终步骤）。

## 4. 验证摘要

```text
项目 venv:  .\.venv\Scripts\python.exe -m pytest -q
            221 passed in 37.14s

干净 venv:  按 requirements.lock 安装 → pip check → pytest -q
            221 passed in 33.60s

性能中位数: Setup 0.000481 s; KeyGen 0.004593 s; Encrypt 0.002111 s;
            Decrypt 0.000901 s; A2BE Decrypt 0.000776 s;
            10 MiB publish 0.087043 s; decrypt 0.070898 s;
            100 MiB Python peak 20.046 MiB (publish) / 12.096 MiB (decrypt).
```

- 测试数构成：原有 38 项 + ABE 专项 181 项 + 交付/复现回归 2 项 = 221 项。
- 所有性能/内存目标达到；详细对比、方法、原始样本与环境见 [测试报告](abe-test-report.md) / [性能 JSON](abe-performance-results.json)。

## 5. 兼容性与升级注意

- 密文包格式、密钥文件格式、ABE 套件 ID、数据库用户版本没有在阶段 7–8 中改变；阶段 0–6 生成的现有密钥/密文包可按原方式继续使用。
- 阶段 7 增加 mclbn256 运行时版本检查：必须为 **1.3.5**；升级该依赖需重新跑配对/格式/性能测试并评估后更新 ADR-0002。
- 新增 `requirements.txt`/`requirements.lock` 首行 UTF-8 coding 声明，修复中文 Windows 下 pip 读取中文注释失败；依赖版本集合未变。
- ABE 窗口默认尺寸改为 1280×900，四个页签内容可纵向滚动；现有的自动化/手工使用方式保持。
- 阶段 8 的交付文档与演示数据是新增文件，不改变原 `data/` 用户数据；请勿用 `demo-data/` 的公开口令保护真实文件。
- 未更改原始 SRS DOCX；最终增补文档独立存在，由项目负责人决定合并。

## 6. 已知限制与残余风险

- 条件语义仍是每维度“具体值/不限”的合取；不支持同维度多值 OR、任意 AND/OR、否定、完整策略隐藏；需要任意发送策略时应采用论文图 5 CP-ABE 并重新设计。
- 无动态撤销、无发送者认证/签名、无 CCA 安全声明或在线账号/服务端。
- AA 受信任；BN254 约 100-bit；msk/密钥/口令主要依赖本机口令加密与 OS 权限/ACL；终端被攻破、恶意依赖或侧信道不在防护范围。
- 公开文件名、受限属性名称、包 ID、协议长度、填充桶近似大小属于公开/残余元数据；准确大小和内容不公开。
- 包导入/导出属于文件管理操作，不新增 FR-17 的审计事件类型；公共列表/解密/发布等已有审计不变。
- UI 在高 DPI/长路径下可能需要调整列宽/窗口；测试机 200% 缩放下截图见 [docs/screenshots/](screenshots/)。
- 测试/性能运行在单一测试机；若答辩机不同，应复跑测试和基准。
- **未完成的人工项**：非开发人员用户手册实测、真实 Windows ACL/共享目录检查、原始 SRS NFR-01 的界面点击耗时测量、最终 Git 提交/标签、原 SRS DOCX 合并、实际课堂演示/录屏（如要求）。见 [阶段 7–8 用户待办](../阶段7-8_用户待办事项.md)。
- FABESA 的 IND-CPA/匿名性证明来自论文，本项目测试不替代形式化证明。

## 7. 交付物索引

- [需求增补](abe-requirements-addendum.md)、[需求追踪矩阵](abe-requirements-traceability.md)、[验收检查表](abe-acceptance-checklist.md)
- [密码设计](abe-crypto-design.md)、[系统设计](abe-system-design.md)、[格式说明](abe-envelope-format.md)、[威胁模型](abe-threat-model.md)
- [测试计划](abe-test-plan.md)、[测试报告](abe-test-report.md)、[缺陷清单](abe-defect-list.md)、[性能 JSON](abe-performance-results.json)
- [用户手册](abe-user-guide.md)、[演示脚本](abe-demo-script.md)、[演示数据说明](../demo-data/README.md)、[PPT](ABE_安全分发_演示.pptx)
- [实现计划](abe-distribution-implementation-plan.md)、[ADR 索引](adr/README.md)、[README](../README.md)

---

**文档结束。** 本版本说明对应 2026-12-20 工作树；正式提交/标签后请由项目负责人更新版本/commit 信息。
