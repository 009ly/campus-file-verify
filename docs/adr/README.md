# 架构决策记录

本目录记录 ABE 安全分发功能在进入编码前的已接受决策。项目负责人已确认实施计划中的默认设定，以下 ADR 作为阶段 0 的结果归档。

- [ADR-0001：采用 FABESA 图 4 KP-ABE 及其属性集合适配](0001-fig4-kpabe-adaptation.md)
- [ADR-0002：配对后端选用 mclbn256（BN254）](0002-pairing-backend-mclbn256.md)
- [ADR-0003：首版采用离线共享分发目录与密文包](0003-offline-distribution-model.md)
- [ADR-0004：首版不启用动态撤销和发送者签名](0004-no-revocation-or-sender-signature.md)

决策日期：2026-12-17；依据：[实现计划](../abe-distribution-implementation-plan.md) §11 和项目负责人的确认。
