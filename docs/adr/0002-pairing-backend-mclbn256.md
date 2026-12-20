# ADR-0002：配对后端选用 mclbn256（BN254）

- 状态：已接受
- 日期：2026-12-17
- 决策者：项目负责人（采纳实现计划默认设定）

## 背景

论文实现使用 Charm 0.50、Python 3.9.16、Ubuntu 22.04 和 BN254，但当前项目是 Windows 11 上的 Python 3.12.3 桌面程序。候选方案为：

- `mclbn256` 1.3.5：C 实现的 BN254 配对库，Python ctypes 包装，MIT 许可；
- `py_ecc` 8.0.0：纯 Python BLS12-381/BN254 实现，免原生依赖但速度慢；
- WSL2 + Charm：接近论文环境，但需要额外运行时和进程/设备边界。

2026-12-17 的本机快速预研使用 Windows 11 / Python 3.12.3：`mclbn256` 单次 G1×G2 配对约 0.28 ms，G1/G2 标量乘约 0.05–0.08 ms；`py_ecc` 8.0.0 在 BLS12-381 上单次配对约 0.59 s。MCL 明显更适合交互式解密。

## 决策

- 首版配对后端使用 **`mclbn256==1.3.5` + BN254**，并将直接依赖加入 `requirements.txt`，精确传递依赖锁定在 `requirements.lock`。
- 在 `campus_file_verify/abe/pairing.py` 中集中封装 MCL：群元素、配对、HashToG1、序列化、严格校验；
- 使用 MCL 的 `hashAndMapTo`，但输入先用带显式域分离的 SHA-256 处理，避免使用已知离散对数的映射；
- `py_ecc` 仅作为未来无原生依赖场景的备选，不进入首版依赖；若使用须重新验收性能和解密耗时；
- 若 MCL 原生轮子无法使用，备选为 WSL2 + Charm 0.50，或经评估的其他高速配对库；不能静默切换曲线。

## 已识别的轮子问题及处理

`mclbn256` 1.3.5 在 Windows 导入时会创建临时目录以释放内嵌 DLL，并立即尝试清理。该 DLL 此时已被当前进程加载，清理触发 `PermissionError`。项目在 `pairing.py` 的加载阶段用一个不自动清理的 `TemporaryDirectory` 替代实现屏蔽该清理；临时目录由操作系统临时目录管理。该兼容层必须保持：

- 只在导入 `mclbn256` 的短窗口内替换 `tempfile.TemporaryDirectory`，之后恢复；
- 不把该加载技巧扩散到业务模块；
- 每次升级 `mclbn256` 都要重新运行配对测试和 Windows 导出检查。

2026-12-20 阶段 7 补充：`pairing._load_mcl` 启动时通过 `importlib.metadata` 校验 `mclbn256` 版本必须为 1.3.5，缺失或错误版本给出可读错误；`tests/abe/test_pairing.py` 覆盖重复加载、版本缺失/错误、临时 DLL 目录兼容。干净 venv 按 `requirements.lock` 安装后已验证通过。

## 后果

- 项目在 Windows 上具备可用的快速 BN254 配对；但引入了原生二进制依赖和内嵌 DLL。
- BN254 约 100-bit 安全等级，与论文实验一致；如课程要求 128-bit 必须改后端和性能目标。
- 需在 `THIRD_PARTY_NOTICES.md` 记录 MCL（BSD-3-Clause）和 mclbn256（MIT）的来源与许可。
- MCL 临时加载目录可能在系统临时目录中保留，属于已知可接受运行特性；不应把系统临时目录作为长期密钥或数据存储。
