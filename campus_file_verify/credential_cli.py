"""独立离线文件验证凭证命令行。

签发端需要本地数据目录中的签名身份；验证端只需要凭证、目标文件和一个
从独立可信渠道获得的签名公钥 PEM，不读取任何本地数据库。
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .cli_io import configure_utf8_stdio
from .credential_service import CredentialService
from .errors import AppError


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="campus-file-verify-credential",
        description="签发或离线验证 .cfvverify 文件验证凭证",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    issue = subparsers.add_parser(
        "issue",
        help="用本机签名身份为文件签发验证凭证",
    )
    issue.add_argument(
        "--data-dir",
        type=Path,
        default=None,
        help="签名身份所在的数据目录；省略时使用本机默认数据目录",
    )
    issue.add_argument("--file", type=Path, required=True, help="待签发凭证的文件")
    issue.add_argument("--out", type=Path, required=True, help="凭证输出路径")
    issue.add_argument(
        "--overwrite",
        action="store_true",
        help="显式替换已有凭证文件",
    )

    export = subparsers.add_parser(
        "export-public-key",
        help="导出当前本地签名公钥 PEM，供验证者独立核对和信任",
    )
    export.add_argument(
        "--data-dir",
        type=Path,
        default=None,
        help="签名身份所在的数据目录；省略时使用本机默认数据目录",
    )
    export.add_argument("--out", type=Path, required=True, help="公钥 PEM 输出路径")
    export.add_argument(
        "--overwrite",
        action="store_true",
        help="显式替换已有公钥文件",
    )

    verify = subparsers.add_parser(
        "verify",
        help="离线验证凭证、目标文件与独立可信签名公钥",
    )
    verify.add_argument("--credential", type=Path, required=True, help="凭证文件")
    verify.add_argument("--file", type=Path, required=True, help="待验证文件")
    verify.add_argument(
        "--trusted-public-key",
        type=Path,
        required=True,
        help="独立可信渠道提供的 RSA 公钥 PEM",
    )
    return parser


def _issue(args: argparse.Namespace) -> int:
    from .bootstrap import build_application
    from .config import AppPaths

    paths = AppPaths(args.data_dir) if args.data_dir is not None else AppPaths.default()
    try:
        application = build_application(paths)
    except Exception as exc:
        print(f"无法初始化签名身份：{exc}", file=sys.stderr)
        return 1
    try:
        result = application.credential_service.issue_file(
            args.file,
            args.out,
            overwrite=args.overwrite,
        )
    except (AppError, OSError) as exc:
        print(f"签发验证凭证失败：{exc}", file=sys.stderr)
        return 1
    print("文件验证凭证签发完成。")
    print(f"凭证编号：{result.credential.credential_id}")
    print(f"文件：{result.credential.file_name}")
    print(f"文件大小：{result.credential.file_size} 字节")
    print(f"文件 SHA-256：{result.credential.file_sha256}")
    print(f"签名者公钥指纹：{result.credential.signer_key_id}")
    print(f"输出文件：{result.path}")
    print("声明创建时间：" + result.credential.created_at + "（不代表可信时间戳）")
    print("凭证不携带公钥；请将签名公钥通过独立可信渠道交给验证者。")
    return 0


def _export_public_key(args: argparse.Namespace) -> int:
    from .bootstrap import build_application
    from .config import AppPaths

    paths = AppPaths(args.data_dir) if args.data_dir is not None else AppPaths.default()
    try:
        application = build_application(paths)
    except Exception as exc:
        print(f"无法初始化签名身份：{exc}", file=sys.stderr)
        return 1
    try:
        target = application.key_manager.export_active_public_key(
            args.out,
            overwrite=args.overwrite,
        )
    except (AppError, OSError) as exc:
        print(f"导出签名公钥失败：{exc}", file=sys.stderr)
        return 1
    print("签名公钥已导出。")
    print(f"当前公钥标识：{application.active_key.key_id}")
    print(f"输出文件：{target}")
    print("请通过独立可信渠道把该公钥交给验证者；不要仅凭凭证内提供的信息信任公钥。")
    return 0


def _verify(args: argparse.Namespace) -> int:
    service = CredentialService()
    try:
        result = service.verify_file(
            args.credential,
            args.file,
            args.trusted_public_key,
        )
    except (AppError, OSError) as exc:
        print(f"验证失败：{exc}", file=sys.stderr)
        return 2
    print("凭证签名验证：通过（使用独立提供的可信公钥）")
    print(f"凭证编号：{result.credential.credential_id}")
    print(f"凭证声明文件名：{result.credential.file_name}")
    print(f"可信公钥指纹：{result.trusted_public_key_id}")
    print(f"声明创建时间：{result.credential.created_at}（不代表可信时间戳）")
    if not result.file_exists:
        print("文件检查：不存在或不是文件")
        return 2
    print(f"文件大小：{result.actual_size} 字节")
    print(f"大小一致：{'是' if result.size_matches else '否'}")
    print(f"文件 SHA-256：{result.actual_sha256}")
    print(f"摘要一致：{'是' if result.sha256_matches else '否'}")
    if result.ok:
        print("结论：验证通过。")
        return 0
    print("结论：验证未通过（凭证签名有效，但目标文件不一致）。")
    return 2


def main(argv: list[str] | None = None) -> int:
    configure_utf8_stdio()
    args = _build_parser().parse_args(argv)
    if args.command == "issue":
        return _issue(args)
    if args.command == "export-public-key":
        return _export_public_key(args)
    if args.command == "verify":
        return _verify(args)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
