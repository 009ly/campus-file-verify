"""NFR-01 性能验证：连续核对约 10 MiB 本地文件 5 次并记录耗时。

运行：
    python scripts/benchmark_verification.py

计时范围为一次 ``VerificationService.verify`` 调用，包含读取文件、计算
SHA-256、验签和写入核对日志；不包含 Tkinter 重绘时间。脚本在临时目录中
初始化独立数据，不会改动项目 ``data`` 目录。
"""

from __future__ import annotations

import statistics
import sys
import tempfile
import time
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from campus_file_verify.bootstrap import build_application  # noqa: E402
from campus_file_verify.config import AppPaths  # noqa: E402

FILE_SIZE_MB = 10
RUNS = 5
TARGET_SECONDS = 3.0


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="campus-file-verify-bench-") as temporary:
        workspace = Path(temporary)
        source = workspace / "10MiB-sample.bin"
        # 使用确定的字节序列，排除生成随机数的耗时。
        chunk = b"campus-file-verify-performance-sample-0123456789abcdef\n"
        with source.open("wb") as handle:
            written = 0
            target = FILE_SIZE_MB * 1024 * 1024
            while written < target:
                piece = chunk[: min(len(chunk), target - written)]
                handle.write(piece)
                written += len(piece)

        application = build_application(AppPaths(workspace / "data"))
        record = application.registration_service.register_file(source)
        print(f"文件大小：{FILE_SIZE_MB} MiB（{target} 字节）")
        print(f"登记编号：{record.id}")
        print(f"连续核对次数：{RUNS}，目标：中位数不超过 {TARGET_SECONDS:.1f} 秒")
        print("-" * 56)

        durations: list[float] = []
        for index in range(1, RUNS + 1):
            started = time.perf_counter()
            outcome = application.verification_service.verify(record.id)
            elapsed = time.perf_counter() - started
            durations.append(elapsed)
            passed = (
                outcome.content_result == "一致"
                and outcome.signature_result == "通过"
                and outcome.log_saved
            )
            print(
                f"第 {index} 次：{elapsed:.4f} 秒 | "
                f"内容={outcome.content_result} 验签={outcome.signature_result} "
                f"日志={'已保存' if outcome.log_saved else '未保存'}"
            )
            if not passed:
                print("核对结果异常，性能测试判定为失败。", file=sys.stderr)
                return 1

        median = statistics.median(durations)
        print("-" * 56)
        print(f"中位耗时：{median:.4f} 秒")
        if median <= TARGET_SECONDS:
            print(f"结论：通过（中位数 <= {TARGET_SECONDS:.1f} 秒）。")
            return 0
        print(f"结论：未通过（中位数 > {TARGET_SECONDS:.1f} 秒）。", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
