"""命令行入口：启动桌面界面或仅初始化本地数据。"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .bootstrap import build_application
from .cli_io import configure_utf8_stdio
from .config import AppPaths


def _enable_windows_dpi_awareness() -> None:
    if sys.platform != "win32":
        return
    try:
        import ctypes

        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        pass


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="campus-file-verify",
        description="面向文件安全的管理与验证系统（本地桌面首版）",
    )
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=None,
        metavar="DIR",
        help="本地数据目录（默认：项目目录下的 data；也可用环境变量 "
        "CAMPUS_FILE_VERIFY_DATA_DIR 指定）",
    )
    parser.add_argument(
        "--abe-data-dir",
        type=Path,
        default=None,
        metavar="DIR",
        help="ABE 数据目录（默认：数据目录下的 abe；也可用环境变量 "
        "CAMPUS_FILE_VERIFY_ABE_DATA_DIR 指定）",
    )
    parser.add_argument(
        "--distribution-dir",
        type=Path,
        default=None,
        metavar="DIR",
        help="ABE 共享分发目录（默认：数据目录下的 distribution；也可用环境变量 "
        "CAMPUS_FILE_VERIFY_DIST_DIR 指定）",
    )
    parser.add_argument(
        "--init-only",
        action="store_true",
        help="只初始化数据库、签名密钥和 ABE 本地状态库，不打开图形界面",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: list[str] | None = None) -> int:
    configure_utf8_stdio()
    args = _build_parser().parse_args(argv)
    if args.data_dir is not None:
        paths = AppPaths(args.data_dir, args.abe_data_dir, args.distribution_dir)
    else:
        base = AppPaths.default()
        paths = AppPaths(
            base.data_dir,
            args.abe_data_dir or base.abe_data_dir,
            args.distribution_dir or base.distribution_dir,
        )

    if args.init_only:
        try:
            application = build_application(paths)
        except Exception as exc:
            print(f"初始化失败：{exc}", file=sys.stderr)
            return 1
        print("初始化完成。")
        print(f"数据目录：{application.paths.data_dir}")
        print(f"数据库：{application.paths.db_path}")
        print(f"当前公钥标识：{application.active_key.key_id}")
        return 0

    _enable_windows_dpi_awareness()
    from .ui.main_window import run

    return run(paths)


if __name__ == "__main__":
    raise SystemExit(main())
