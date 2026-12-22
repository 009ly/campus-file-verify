# ADR-0012：PyInstaller onedir 打包与 Windows CI

- 日期：2026-12-22
- 状态：已接受（0.4.0）

## 背景

课程交付需要 Windows 可执行程序，且不希望用户先安装 Python 和依赖。`mclbn256` 1.3.5 在导入时动态加载内嵌 DLL，并通过 `importlib.metadata` 检查版本；直接打包容易缺模块/元数据。GUI 与凭证命令行也需要不同的控制台/窗口子系统。

## 决策

- 使用 PyInstaller 6.22.3，`requirements-build.txt` 独立列出构建依赖，不改变运行/测试锁定。
- 构建两个 onedir 产物：
  - `CampusFileVerify.exe`（windowed）为 GUI；
  - `cfv-credential.exe`（console）为独立凭证命令行。
- 构建显式收集 `campus_file_verify` 子模块、隐藏导入 `mclbn256`/`mclbn256.mclbn256`，并复制 `mclbn256` 元数据。
- 打包后默认数据目录为 exe 同级 `data/`，不写入 `_internal`；可用 `--data-dir` 或环境变量覆盖。
- Windows CI 运行 `pytest`，随后安装构建依赖、构建、在临时目录复制产物执行冒烟并上传 artifact。
- 一键演示脚本使用独立的 `demo-data-v040/`，避免覆盖旧 `demo-data/`；启动脚本优先使用打包 exe。

## 影响

- onedir 产物较大（约 40 MB/套），未做单文件 exe、代码签名、自动更新或安装器。
- `mclbn256` 的版本元数据必须在构建中显式保留；升级该库时要重新验证打包冒烟。
- 当前机器已完成构建和冒烟；GitHub Actions 工作流已添加并随分支推送运行，远端结果见该分支最新 Actions 记录。
- 英文 Windows/CP1252 与重定向输出由 CLI 入口的 UTF-8 标准流重配、回归测试及打包冒烟覆盖；干净 Windows 机器/账户、SmartScreen/杀软提示仍需人工验收。
