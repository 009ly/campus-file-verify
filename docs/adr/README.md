# 架构决策记录

本目录记录 ABE 安全分发功能在进入编码前/变更时接受的决策。项目负责人已确认实施计划中的默认设定和 P0/P1-A 审查修改范围。

- [ADR-0001：采用 FABESA 图 4 KP-ABE 及其属性集合适配](0001-fig4-kpabe-adaptation.md)
- [ADR-0002：配对后端选用 mclbn256（BN254）](0002-pairing-backend-mclbn256.md)
- [ADR-0003：首版采用离线共享分发目录与密文包](0003-offline-distribution-model.md)
- [ADR-0004：首版不启用动态撤销和发送者签名](0004-no-revocation-or-sender-signature.md)（发送者签名部分已由 ADR-0005 取代；动态撤销仍不提供）
- [ADR-0005：v2 发送者签名与本地可信联系人](0005-v2-sender-signature-and-trusted-contacts.md)
- [ADR-0006：签名私钥使用 OS 密钥保管库与显式迁移](0006-os-vault-signing-key-protection.md)
- [ADR-0007：AA 独立签名公钥与已签名公开参数清单](0007-aa-signed-public-parameters.md)
- [ADR-0008：路径隔离、无覆盖提交与事务性恢复](0008-p0-integrity-and-path-hardening.md)
- [ADR-0009：受保护的内容寻址历史快照](0009-version-snapshots.md)
- [ADR-0010：数字签收回执的独立公钥信任模型](0010-receipt-trust.md)
- [ADR-0011：不携带公钥的离线文件验证凭证](0011-offline-verification-credential.md)
- [ADR-0012：PyInstaller onedir 打包与 Windows CI](0012-windows-packaging-ci.md)

决策日期：ADR-0001～0004 为 2026-12-17；ADR-0005～0008 为 2026-12-21；ADR-0009～0012 为 2026-12-22。依据：[实现计划](../abe-distribution-implementation-plan.md) §11、项目负责人确认、P0/P1-A 审查修改计划及 0.4.0 P1-B 优先范围。
