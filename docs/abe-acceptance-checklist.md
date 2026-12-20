# ABE 安全分发最终验收检查表

| 项目 | 内容 |
|---|---|
| 文档版本 | v1.0 |
| 日期 | 2026-12-20 |
| 适用代码 | `campus-file-verify` 0.2.0（2026-12-20 工作树；Git 提交/标签待项目负责人完成） |
| 依据 | [实现计划](abe-distribution-implementation-plan.md) §10、[需求增补](abe-requirements-addendum.md)、[测试报告](abe-test-report.md) |
| 结论 | 自动化测试、代码/文档交付项已通过；“待项目负责人”项需在最终提交前完成 |

图例：`[x]` 已完成并有证据；`[ ]` 未完成（见“待项目负责人”说明）。

## 1. 功能与安全

- [x] AA 可初始化系统并导出/导入公钥；msk 和接收者密钥不出现在分发目录、日志或明文数据库字段中。— 自动化测试 + 公开面/密钥文件扫描。
- [x] A/B/C 三个接收者可按属性获得独立密钥；非法/缺失属性有明确处理。— `test_keyfiles_authority.py`、`test_service_authority.py`。
- [x] 发送者只能从属性字典选择条件值，公开预览只显示受限属性名称。— `schema.py` 校验、UI 只读控件、`test_adaptation.py`、UI 流程测试。
- [x] 同一文件多次加密产生不同密文；原文件不在分发目录/不被修改。— `test_same_file_reencrypted_produces_different_package_bytes`、`test_publish_list_and_decrypt_full_roundtrip`。
- [x] 公开列表只包含文件名、受限属性名称及必要协议字段；不含属性值/正文/发送者/大小/时间/摘要/备注。— UI 列检查、`test_security_audit.py` 和扫描测试。
- [x] A/B/C 解密矩阵符合 §2.5；同密文可被多个合格接收者解密。— `test_abc_full_envelope_matrix`、演示数据矩阵检查。
- [x] 不满足、密文损坏、参数/版本不匹配不能得到文件，提示不泄露具体策略值。— `test_tampered_header_manifest_abe_and_file_chunks_are_rejected`、`test_wrong_attributes_and_tampered_ciphertext_have_same_public_error`。
  - 注：参数/版本不匹配使用特定的安全错误，不输出文件、不显示属性值；不匹配与密文损坏共用业务通用失败文本。
- [x] 合谋/跨密钥拼接不能获得未授权访问（按测试方法验证；朴素行拼接尝试失败）。— `test_cross_recipient_row_splicing_cannot_combine_missing_attributes`；正式抗合谋性依赖论文证明。
- [x] 密钥文件错误口令/篡改被拒绝；重签发和备份恢复流程有效。— `test_keyfiles_authority.py`、`test_service_authority.py`。
- [x] 文件、清单或公开头任意篡改均被检测；无明文临时文件残留。— 篡改测试、包写入/导入导出清理测试。
- [x] 重启后数据可用；现有登记/核对功能和测试无回归。— 重启测试、原 38 项测试与全量回归。

## 2. 性能与可交付

- [x] §7.7 的 ABE 和文件加解密初始目标达成，记录机器、方法、样本。— 见测试报告 §5；原始 JSON。
- [x] 单元、集成、界面、安全、回归测试通过；跳过项有说明。— 221 项通过（0 失败）；本机无跳过。
- [ ] 用户手册按步骤由**未参与开发的人**完成一次完整演示并把结果填入用户手册 §9。— **待项目负责人组织**（OPEN-01）。
- [x] SRS 增补、密码设计、系统设计、包格式、威胁模型、测试计划/报告、缺陷清单、ADR、README、依赖锁定、第三方许可说明齐全。— 见文末清单。
- [x] 论文图 4 与实现的对应、发送条件适配、已知限制在最终文档中明确。— 密码设计、系统设计、威胁模型、用户手册、PPT。
- [x] 最终演示脚本、截图和 PPT 已形成；可在课堂演示。— 演示脚本、`docs/screenshots/`、PPT；**录屏/实际课堂演示为项目负责人执行项**。

## 3. 最终交付包检查

- [x] 可运行代码、测试代码、依赖/锁文件、README。
- [x] 需求增补、密码设计、系统设计、密文包格式、用户手册、测试计划/报告、缺陷清单、威胁模型、ADR。
- [x] 演示数据（`demo-data/`）、截图（`docs/screenshots/`）、演示脚本、PPT。
- [x] 最终验收检查表、需求追踪矩阵。
- [ ] 版本标签/提交记录（Git commit/tag）— 当前工作树未提交，**待项目负责人**（OPEN-03）。
- [ ] 真实多用户 Windows 账户/共享目录 ACL 与只读共享检查 — **待项目负责人**（OPEN-02）。
- [ ] 原始 SRS NFR-01 的界面点击耗时 5 次测量 — **待项目负责人**（OPEN-07）。
- [ ] 最终 SRS DOCX 合并/签字 — 当前原 DOCX 不改，提供 [需求增补](abe-requirements-addendum.md)；由项目负责人决定（OPEN-04）。

## 4. 待项目负责人完成的事项

1. 安排一名未参与开发的同学/老师，按 [用户手册](abe-user-guide.md) §9 完成一次独立实测并签字/附图；如发现手册步骤问题，修正后复测。
2. 在真实 Windows 账户/共享目录上检查：ABE 数据目录/备份目录 ACL、分发目录写权限、密钥文件访问权限；如使用共享目录，按需设置只读/受限写入。
3. 复核全部修改，确认演示密钥/口令与课程隐私要求相符，然后提交 Git 并打版本标签（建议 `v0.2.0-abe`）；把实际 commit/tag 写入本表和测试报告。
4. 决定是否把 [需求增补](abe-requirements-addendum.md) 合并进原始 SRS DOCX；当前保留原 DOCX 未改动。
5. 按课程 PPT 模板填入组员/日期/封面，完成课堂演示；如课程要求录屏，按演示脚本录屏。
6. 若最终答辩机不是本次测试机，按 README 重新安装依赖、运行测试和性能基准，并记录新机器结果。
7. 按原始 SRS NFR-01 在最终电脑上从界面连续 5 次测量“点击‘核对文件’到结果显示”的耗时（≤3 秒），记录并附入项目报告；详见 [阶段 7–8 用户待办](../阶段7-8_用户待办事项.md) B0。

## 5. 交付文档清单

- [README](../README.md)、[许可证](../LICENSE)、[第三方组件声明](../THIRD_PARTY_NOTICES.md)、`requirements.txt`、`requirements.lock`
- [实现计划](abe-distribution-implementation-plan.md)、[需求修改说明](../../FABESA_需求修改说明.md)（工作区根目录）、[需求增补](abe-requirements-addendum.md)、[需求追踪矩阵](abe-requirements-traceability.md)
- [密码设计](abe-crypto-design.md)、[系统设计](abe-system-design.md)、[密文包/密钥文件格式](abe-envelope-format.md)、[威胁模型](abe-threat-model.md)
- [测试计划](abe-test-plan.md)、[测试报告](abe-test-report.md)、[缺陷清单](abe-defect-list.md)、[性能 JSON](abe-performance-results.json)
- [用户手册](abe-user-guide.md)、[演示脚本](abe-demo-script.md)、[演示数据说明](../demo-data/README.md)、[演示 PPT](ABE_安全分发_演示.pptx)、`docs/screenshots/`
- [ADR 索引](adr/README.md)（ADR-0001～0004）
- [阶段 7–8 用户待办](../阶段7-8_用户待办事项.md)

## 6. 验收签字

- 自动化/文档执行人（开发）复核：________________ 日期：____________
- 项目负责人对上述未完成项确认/签字：________________ 日期：____________
- 最终版本 commit/tag：________________________________________________

---

**文档结束。** 详细执行结果见 [测试报告](abe-test-report.md)；本检查表在项目负责人完成 OPEN-01～OPEN-07 后应更新为最终签字版本。
