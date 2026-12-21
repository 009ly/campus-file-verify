# ABE 安全分发验收检查表（0.3.0 / P0 + P1-A）

| 项目 | 内容 |
|---|---|
| 文档版本 | v1.1（2026-12-21，P0/P1-A 增补） |
| 日期 | 2026-12-21 |
| 适用代码 | `campus-file-verify` 0.3.0（审查基线 `a3a0365`，分支 `fix/p0-p1a`；未提交/未推送/未打标签） |
| 依据 | [实现计划](abe-distribution-implementation-plan.md) §10、[需求增补](abe-requirements-addendum.md)、[P0/P1-A 实施报告](abe-p0-p1a-implementation-report.md)、[测试报告](abe-test-report.md) |
| 结论 | 本轮 P0-01～P0-07、FR-20、FR-21 的自动化与文档交付已通过；负责人迁移、真实 ACL、独立实测、截图/PPT、提交/标签等人工项尚未完成 |

图例：`[x]` 已完成并有证据；`[ ]` 未完成（见“待项目负责人”说明）。

## 1. 0.3.0 P0/P1-A 功能与安全验收

- [x] **P0-01 路径隔离**：分发/备份目录与数据、签名密钥、数据库、已知备份目录使用统一规范化/双向包含策略，处理 Windows 大小写、符号链接/junction。— `test_path_policy.py`、`test_backup_hardening.py`；本机链接/目录联接组合用例通过。
- [x] **P0-02 原子无覆盖**：默认不覆盖目标，显式覆盖才 replace；临时文件同卷、fsync、失败清理；跨进程竞争/写锁验证。— `tests/test_fileops.py` 7 项及原有覆盖拒绝回归。
- [x] **P0-03 签名私钥保护**：PKCS#8 加密 + Windows DPAPI 保管；状态诊断；旧 PEM 显式迁移；缺失/保险库不可用不静默轮换；显式轮换；核对不要求解锁。— `test_key_protection.py`、`test_keytool.py`；旧密钥迁移需负责人先备份后执行。
- [x] **P0-04 AA 已签名公开参数**：AA 独立签名身份、清单字段/内容绑定、未信任 AA/篡改/已有系统拒绝、信任后导入；旧版参数明确标为未认证。— `test_signed_public_params.py`、UI/CLI 测试。
- [x] **P0-05 事务性输出/备份/恢复**：解密 staging、备份 SQLite 快照/文件范围/哈希清单、恢复 staging+切换回滚、公开参数成组事务与启动恢复、旧备份兼容。— 第二遍失败注入、`test_backup_hardening.py`、`test_transactions.py`。
- [x] **P0-06 界面后台/关闭保护**：主窗口登记/核对/安全发送前核对后台执行；后台任务未完成时拒绝关闭；ABE 后台任务与主窗口联动。— `tests/test_ui_smoke.py` 17 项（含后台/关闭）。
- [x] **P0-07 状态/审计/历史**：结构可解析≠认证；v1/未知/撤销/严格模式状态分开；密文包导入导出、公开参数导入导出、信任登记、分发历史事件及保存状态独立警告。— `test_signed_distribution.py`、UI/CLI 测试。
- [x] **FR-20 发送者签名**：v2 加密清单携带 RSA-PSS/SHA-256 签名，绑定公开头摘要、ABE 密文摘要、schema 内容摘要、文件清单/公开显示名/签名者公钥；未知/撤销/严格模式/版本错配拒绝；v1 仍可读。— `test_package_signature.py`、`test_signed_distribution.py`、UI/CLI 签名与信任测试。
- [x] **FR-21 登记/发布/领取闭环**：主窗口“安全发送”先核对再预填、发布前复核；解密后“验证并登记”“打开文件位置”；来源登记引用、本地发件/收件历史；自定义公开显示名仅 v2。— `test_signed_distribution.py`、UI 安全发送/收件/历史测试。
- [x] **兼容性与迁移**：0.2.0 的 221 项基线保留；旧 v1 包/接收者密钥/旧公开参数/旧备份兼容；`abe.sqlite` 1→2（新增可信公钥/分发历史）；`app.db` 不变。— 全套回归和迁移测试。
- [x] **测试/性能**：项目 `.venv` 与全新 venv 均 **272 passed，0 failed，0 skipped**；ABE 性能/100 MiB 内存和原登记/核对业务层基准重测达标。— [测试报告](abe-test-report.md) §11、[性能 JSON](abe-performance-results.json)。
- [x] **文档**：README、需求增补/追踪、架构/密码/格式/威胁模型、测试计划/报告、用户手册/演示脚本、ADR-0005～0008、实施报告和用户待办已按 0.3.0 更新或补充。— 见 §5。
- [ ] 旧真实 `data/` / `demo-data/` 的备份和签名密钥迁移、迁移后真实数据验证。— **负责人执行**，本次未改写这些目录。
- [ ] 真实 Windows NTFS ACL/共享目录权限/多用户隔离。— **负责人/部署环境**。
- [ ] 独立非开发人员用户手册实测、NFR-01 界面点击耗时（≤3 秒 × 5 次）。— **负责人组织**。
- [ ] 0.3.0 新界面截图/汇报 PPT/课堂演示或录屏。— **负责人明确后续制作**；本次未改 PPT。
- [ ] 最终 Git 提交/标签/push、原 SRS DOCX 是否合并。— **负责人决定**。

## 2. 0.2.0 阶段 7–8 基线仍保持的验收项

- [x] AA 可初始化并导出/导入公钥；msk/接收者密钥不出现在分发目录、日志或明文数据库字段。
- [x] A/B/C 独立密钥、属性条件矩阵、同密文多接收者；非法/缺失属性有明确处理。
- [x] 发送者只能从字典选择条件值，公开预览只显示受限属性名称。
- [x] 同文件重复加密密文不同；原文件不修改/不复制到分发目录。
- [x] 公开列表仅包含允许字段；不含属性值/正文/签名者/精确大小/时间/摘要。
- [x] 篡改、错误口令、参数/字典不匹配、合谋行拼接、路径/资源边界有负例测试。
- [x] 重启/恢复/丢失 msk 后既有密钥可解密；原登记/核对/日志无回归。
- [x] 0.2.0 阶段的性能目标、公开面扫描、干净 venv、需求和 ADR 文档保持；当前 0.3.0 重新运行结果见 §11。
- [ ] 0.2.0 的独立用户实测、真实 ACL、NFR-01、最终 Git/标签、SRS DOCX 合并（与 0.3.0 人工项合并处理）。
- [ ] 0.2.0 的 `docs/ABE_安全分发_演示.pptx` 及截图尚未更新到 0.3.0；不得把旧 PPT 当成本轮新功能证据。

## 3. 最终交付包检查（0.3.0 本地工作树）

- [x] 可运行代码、测试代码、依赖/锁文件、README、许可证/第三方声明。
- [x] 新增源码：`fileops.py`、`path_safety.py`、`vault.py`、`signing.py`、`keytool.py`、`abe/aa_signing.py`、`public_params.py`、`package_signature.py`、`trust.py`、`backup.py`、`transactions.py`、`directories.py` 及配套 UI/CLI 改动。
- [x] 需求增补/追踪、密码设计、系统设计、v1/v2 格式、威胁模型、测试计划/报告、用户手册、演示脚本、ADR、README、实施报告、用户待办。
- [x] 0.2.0 文档/截图/PPT 保留为历史材料；0.3.0 不伪造新截图/PPT。
- [x] 性能 JSON（0.3.0）及 0.2.0 基线；干净 venv 结果；新增 51 项测试记录。
- [x] 新 ADR：[ADR-0005](adr/0005-v2-sender-signature-and-trusted-contacts.md)、[ADR-0006](adr/0006-os-vault-signing-key-protection.md)、[ADR-0007](adr/0007-aa-signed-public-parameters.md)、[ADR-0008](adr/0008-p0-integrity-and-path-hardening.md)。
- [ ] Git commit/tag/push（本次未执行）。
- [ ] 最终负责人人工验收清单全部勾选。

## 4. 待项目负责人完成的事项

1. 先备份现有 `data/` 和 `demo-data/`，再按 [0.3.0 用户待办](../0.3.0_用户待办事项.md) 执行旧签名密钥迁移；不要把真实密钥、真实数据或公开演示密钥库提交 Git。
2. 在真实 Windows 账户/共享目录上检查 ABE 数据/备份/签名密钥目录 ACL、分发目录写权限、不同 Windows 用户隔离；DPAPI/备份不跨用户/机器的限制需在部署说明中满足。
3. 安排未参与开发的人按 [用户手册](abe-user-guide.md) §10 完成六页签、信任/签名/安全发送/验证登记实测并签字/附图；修正问题后复测。
4. 按原始 SRS NFR-01 在最终电脑上从界面连续 5 次测量“点击核对文件到结果显示”的耗时（≤3 秒），记录并附入项目报告。
5. 在**新目录**重新生成演示数据（`prepare_abe_demo.py --output <新目录>`），重拍 0.3.0 六页签/信任/历史截图并重做汇报 PPT；旧 `demo-data/`、旧截图和 PPT 不覆盖真实数据/用户文件。
6. 复核全部修改后决定提交 Git、打版本标签（建议 `v0.3.0-p0-p1a`）和 push；当前工作树未提交。若答辩机不同，按 README 重新安装依赖、运行测试/性能并记录新机器结果。
7. 决定是否把 [需求增补](abe-requirements-addendum.md) 合并进原始 SRS DOCX；当前原 DOCX 未改动。

## 5. 交付文档清单

- [README](../README.md)、[0.3.0 用户待办](../0.3.0_用户待办事项.md)、[阶段 7–8 用户待办](../阶段7-8_用户待办事项.md)、[许可证](../LICENSE)、[第三方组件声明](../THIRD_PARTY_NOTICES.md)、`requirements.txt`、`requirements.lock`
- [实现计划](abe-distribution-implementation-plan.md)、[需求修改说明](../../FABESA_需求修改说明.md)、[需求增补](abe-requirements-addendum.md)、[需求追踪矩阵](abe-requirements-traceability.md)
- [密码设计](abe-crypto-design.md)、[系统设计](abe-system-design.md)、[密文包/密钥文件格式](abe-envelope-format.md)、[威胁模型](abe-threat-model.md)
- [测试计划](abe-test-plan.md)、[测试报告](abe-test-report.md)、[缺陷清单](abe-defect-list.md)、[性能 JSON](abe-performance-results.json)、[0.2.0 性能 JSON](abe-performance-results-0.2.0.json)
- [用户手册](abe-user-guide.md)、[演示脚本](abe-demo-script.md)、[演示数据说明](../demo-data/README.md)、[演示 PPT](ABE_安全分发_演示.pptx)（仍为 0.2.0）、`docs/screenshots/`（仍为 0.2.0）
- [P0/P1-A 实施与验收报告](abe-p0-p1a-implementation-report.md)
- [ADR 索引](adr/README.md)（ADR-0001～0008）

## 6. 验收签字

- 自动化/文档执行人（开发）复核：________________ 日期：____________
- 项目负责人对人工/迁移/提交项确认/签字：________________ 日期：____________
- 最终版本 commit/tag：________________________________________________

---

**文档结束。** 详细自动化结果见 [测试报告](abe-test-report.md) 与 [实施报告](abe-p0-p1a-implementation-report.md)；本检查表在负责人完成 §4 后应更新为最终签字版本。
