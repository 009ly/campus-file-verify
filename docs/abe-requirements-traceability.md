# ABE 安全分发需求追踪矩阵

| 项目 | 内容 |
|---|---|
| 文档版本 | v1.0 |
| 日期 | 2026-12-20 |
| 适用代码 | `campus-file-verify` 0.2.0（2026-12-20 工作树；Git 提交/标签待项目负责人完成） |
| 需求基线 | [需求增补](abe-requirements-addendum.md)、根目录 [FABESA_需求修改说明.md](../../FABESA_需求修改说明.md) |

说明：原有 FR-01～FR-07 及对应问卷依据保持不变；当前自动化测试中的原有 38 项全部通过。下表追踪新增需求 FR-08～FR-19、NFR-04～NFR-08。

## 1. 功能需求

| SRS ID | 实现模块 | 主要测试/证据 | 结果 | 文档位置 |
|---|---|---|---|---|
| FR-08 初始化与参数发布 | `abe/authority.py`、`keyfiles.py`、`pairing.py`、`bootstrap.py`、`ui/abe_window.py` | `test_keyfiles_authority.py::test_authority_initialize_and_persist`、`test_authority_initialize_refuses_to_overwrite_partial_files`；`test_service_authority.py::test_sender_only_data_dir_imports_public_parameters_and_publishes`；`test_cli.py::test_cli_export_import_public_parameters_and_sender_only_publish`；UI 公开参数导入测试 | 通过 | 本文；[需求增补](abe-requirements-addendum.md) FR-08；[密码设计](abe-crypto-design.md)；[系统设计](abe-system-design.md)；[格式说明](abe-envelope-format.md) |
| FR-09 登记与签发 | `adaptation.py`、`kpabe.py`、`authority.py`、`store.py`、`ui/abe_window.py` | `test_keyfiles_authority.py::test_authority_issues_independent_keys_and_records_no_secret_values`、`test_authority_reissue_keeps_old_keys_and_files`；`test_service_authority.py::test_full_authority_service_flow_and_audit`；UI 完整流程 | 通过 | 需求增补 FR-09；系统设计 §4.1 |
| FR-10 接收者密钥管理与解锁 | `keyfiles.py`、`adaptation.py`、`ui/abe_window.py` | `test_keyfiles_authority.py::test_recipient_key_file_roundtrip_and_wrong_password`、`test_recipient_key_file_rejects_header_and_payload_mismatch`；`test_security_audit.py::test_public_header_package_audit_db_and_key_file_do_not_leak_private_data`；UI 解锁测试 | 通过 | 需求增补 FR-10；[格式说明](abe-envelope-format.md) §8；用户手册 §4 |
| FR-11 发送条件配置 | `schema.py`、`ui/abe_window.py`、`cli.py` | `test_adaptation.py::test_sender_condition_maps_values_to_any_without_leaking_names`、`test_sender_condition_validation`、`test_abc_condition_matrix`；UI 条件控件和预览测试；CLI 全不限确认测试 | 通过 | 需求增补 FR-11；[密码设计](abe-crypto-design.md) §4；用户手册 §3 |
| FR-12 文件加密与发布 | `hybrid.py`、`envelope.py`、`service.py`、`ui/abe_window.py` | `test_service_integration.py::test_publish_list_and_decrypt_full_roundtrip`、`test_same_file_reencrypted_produces_different_package_bytes`、`test_ten_mib_file_streaming_roundtrip`；`test_hybrid_envelope.py` 全套；UI 流程 | 通过 | 需求增补 FR-12；[格式说明](abe-envelope-format.md)；[系统设计](abe-system-design.md) §4.2 |
| FR-13 公开列表 | `service.py::scan_distribution`、`ui/abe_window.py`、审计 | `test_service_integration.py::test_public_list_skips_bad_and_temporary_files`、`test_abc_full_envelope_matrix`；UI 列表列/字段测试；`test_security_audit.py::test_public_header_package_audit_db_and_key_file_do_not_leak_private_data` | 通过 | 需求增补 §4；[格式说明](abe-envelope-format.md) §2；用户手册 §4 |
| FR-14 接收者解密领取 | `service.py::decrypt_package`、`adaptation.py`、`kpabe.py`、`ui/abe_window.py` | `test_service_integration.py` A/B/C 矩阵、篡改、已有输出拒绝；`test_service_authority.py::test_recipient_only_data_dir_can_list_and_decrypt`；`test_security_audit.py::test_wrong_attributes_and_tampered_ciphertext_have_same_public_error`；UI 完整流程 | 通过 | 需求增补 FR-14；[系统设计](abe-system-design.md) §4.3；用户手册 §4 |
| FR-15 完整性/版本/异常 | `envelope.py`、`hybrid.py`、`service.py`、`authority.py` | `test_hybrid_envelope.py` 篡改/截断/头边界全套；`test_service_integration.py::test_tampered_header_manifest_abe_and_file_chunks_are_rejected`、参数/字典不匹配测试；`test_security_audit.py::test_oversized_section_declaration_and_path_like_names_are_rejected` | 通过 | 需求增补 FR-15；[格式说明](abe-envelope-format.md)；威胁模型 §4.7 |
| FR-16 分发目录与密文包管理 | `service.py`（发布/扫描/`import_package_file`/`export_package_file`）、`ui/abe_window.py`、CLI | `test_service_integration.py::test_package_import_export_roundtrip_and_no_overwrite`、`test_publish_rejects_missing_distribution_directory`、`test_publish_failure_leaves_no_valid_or_temporary_package`、`test_package_transfer_write_failure_removes_temporary_file`；UI 完整流程中的导出→导入；公开列表跳过损坏文件测试 | 通过 | 需求增补 FR-16；系统设计 §4.6；[缺陷清单](abe-defect-list.md) ABE-D-003/004；用户手册 §3.3 |
| FR-17 本地审计 | `store.py`、`authority.py`、`service.py`、`ui/abe_window.py`、CLI | `test_keyfiles_authority.py::test_store_audit_contract_and_user_version`；`test_service_authority.py::test_full_authority_service_flow_and_audit`、`test_service_publish_without_system_is_audited`；`test_security_audit.py` 数据库泄漏扫描；UI 只读审计入口代码走查 | 通过 | 需求增补 FR-17；[系统设计](abe-system-design.md) §3.3/§6；[威胁模型](abe-threat-model.md) §4.3 |
| FR-18 与现有功能集成 | `bootstrap.py`、`ui/main_window.py`、`__main__.py`、`abe_window.py` | 原 38 项测试全部通过；`test_ui_smoke.py::test_main_window_opens_abe_window_with_four_tabs`（关闭后主窗口仍在）；全量回归 | 通过 | 需求增补 FR-18；[系统设计](abe-system-design.md) §8；[测试报告](abe-test-report.md) |
| FR-19 备份恢复 | `authority.py`、`store.py`、`ui/abe_window.py` | `test_keyfiles_authority.py::test_backup_and_restore_into_fresh_data_dir`、`test_backup_rejects_overlap_and_nonempty_destination`、`test_restore_rejects_incomplete_backup`；`test_service_authority.py::test_backup_restore_then_decrypt_original_package`（恢复后解密并继续签发）、`test_lost_msk_prevents_issuance_but_existing_key_still_decrypts` | 通过 | 需求增补 FR-19；系统设计 §4.5；用户手册 §5 |

## 2. 非功能需求

| SRS ID | 实现/证据 | 结果 | 文档位置 |
|---|---|---|---|
| NFR-04 性能与文件处理 | `scripts/benchmark_abe.py` 5 次采样；[性能 JSON](abe-performance-results.json)；[测试报告](abe-test-report.md) §5；10 MiB/100 MiB 流式测试；UI 后台线程测试 | 通过（全部目标见测试报告） | 需求增补 NFR-04；实现计划 §7.7；测试报告 §5 |
| NFR-05 安全与隐私 | `test_security_audit.py`（合谋拼接、公开面扫描、密钥保护、统一错误、资源边界）；`test_service_integration.py` A/B/C 与篡改；[威胁模型](abe-threat-model.md) | 通过自动化检查；真实 Windows ACL/共享权限为待人工确认项 | 需求增补 §3/§4；威胁模型；测试报告 §4 |
| NFR-06 备份恢复 | `test_keyfiles_authority.py` 备份/恢复；`test_service_authority.py` 恢复后用旧密钥解密并继续签发；丢失 msk 负例；用户手册 §5 | 通过 | 需求增补 NFR-06；系统设计 §4.5；用户手册 §5 |
| NFR-07 日志与审计 | `test_store_audit_contract_and_user_version`；全流程/失败审计事件；数据库/包/密钥文件泄漏扫描；UI 审计只读入口；`audit_saved` 警告路径 | 通过自动化；审计写入失败时主题结果保留由代码路径和测试注入检查 | 需求增补 NFR-07；系统设计 §3.3/§6；测试报告 §4 |
| NFR-08 可维护/可测试/可复现 | 核心独立于 Tkinter/数据库；测试随机源仅注入；`tests/test_packaging.py`；MCL 加载/版本测试；干净 venv 安装锁定依赖并全量通过；`pip check` | 通过 | 需求增补 NFR-08；测试报告 §2/§6；[ADR-0002](adr/0002-pairing-backend-mclbn256.md) |

## 3. 测试计划编号对照

实现计划中的 UT/IT/ST 编号映射见 [abe-test-plan.md](abe-test-plan.md) §5；最终执行结果与验收矩阵见 [abe-test-report.md](abe-test-report.md)；最终人工/提交项见 [abe-acceptance-checklist.md](abe-acceptance-checklist.md) 和 [阶段 7–8 用户待办](../阶段7-8_用户待办事项.md)。
