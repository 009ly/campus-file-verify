"""签名密钥维护命令行：查看状态、显式迁移、显式轮换。

示例::

    python -m campus_file_verify.keytool status --data-dir D:\\cfv-data
    python -m campus_file_verify.keytool migrate-legacy --data-dir D:\\cfv-data
    python -m campus_file_verify.keytool rotate --data-dir D:\\cfv-data --confirm
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .cli_io import configure_utf8_stdio
from .config import AppPaths
from .database import Database
from .errors import AppError
from .keys import KeyManager


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="campus-file-verify-keytool",
        description="本地签名密钥状态、迁移与显式轮换",
    )
    parser.add_argument(
        "action",
        choices=("status", "migrate-legacy", "rotate", "export-public"),
    )
    parser.add_argument("--data-dir", type=Path, default=None, metavar="DIR")
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        metavar="FILE",
        help="export-public 的输出 PEM 文件",
    )
    parser.add_argument("--confirm", action="store_true", help="确认显式签名密钥轮换")
    return parser


def _manager(data_dir: Path | None) -> tuple[AppPaths, Database, KeyManager]:
    paths = AppPaths.default() if data_dir is None else AppPaths(data_dir)
    paths.ensure()
    database = Database(paths.db_path)
    database.initialize()
    return paths, database, KeyManager(paths, database)


def main(argv: list[str] | None = None) -> int:
    configure_utf8_stdio()
    args = _build_parser().parse_args(argv)
    try:
        _paths, database, manager = _manager(args.data_dir)
        if args.action == "status":
            state = manager.signing_key_state()
            active = database.get_active_key()
            print(f"签名密钥状态：{state.value}")
            if active is not None:
                print(f"当前公钥标识：{active.key_id}")
            print(f"活动密钥：{'有' if active is not None else '无'}")
            print(
                "保护方式：PKCS#8 加密私钥 + 本机 OS 密钥保管（Windows 为 DPAPI）；"
                "旧版未加密 PEM 必须显式迁移。"
            )
            return 0
        if args.action == "export-public":
            if args.out is None:
                print("export-public 需要 --out FILE 指定输出路径。", file=sys.stderr)
                return 2
            target = manager.export_active_public_key(args.out)
            active = database.get_active_key()
            print("本机签名公钥已导出。")
            print(f"公钥指纹：{active.key_id if active is not None else '未知'}")
            print(f"输出文件：{target}")
            print("请通过独立可信渠道交给接收者，并在导入信任时核对指纹。")
            return 0
        if args.action == "migrate-legacy":
            record = manager.migrate_legacy_signing_key()
            print("旧版未加密签名私钥已迁移为加密存储。")
            print(f"公钥标识：{record.key_id}")
            print("原私钥已用本机 OS 保管库封存为 .legacy.bak，未静默删除。")
            return 0
        if not args.confirm:
            print("轮换会生成新活动公钥并退役旧公钥；请追加 --confirm 显式确认。", file=sys.stderr)
            return 2
        record = manager.rotate_signing_key()
        print("签名密钥已显式轮换。")
        print(f"新公钥标识：{record.key_id}")
        print("旧公钥/旧私钥文件保留，历史登记仍按数据库中的旧公钥验证。")
        return 0
    except (AppError, OSError) as exc:
        print(f"操作失败：{exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
