"""ABE 安全分发的轻量命令行入口。

示例（在 campus-file-verify 目录执行，参数也可放在子命令之后）::

    python -m campus_file_verify.abe.cli init --data-dir D:\\abe-demo --password admin
    python -m campus_file_verify.abe.cli issue --data-dir D:\\abe-demo \\
        --recipient A --attr 学校=JNU --attr 学院=计算机学院 \\
        --attr 培养阶段=研究生 --attr 专业=密码学 \\
        --admin-password admin --export-password recipient-a
    python -m campus_file_verify.abe.cli publish --data-dir D:\\abe-demo \\
        --file report.txt --condition 学院=计算机学院 --distribution-dir D:\\dist
    python -m campus_file_verify.abe.cli list --distribution-dir D:\\dist
    python -m campus_file_verify.abe.cli decrypt --data-dir D:\\abe-demo \\
        --package D:\\dist\\<package_id>.cfvabe \\
        --key-file D:\\abe-demo\\abe\\keys\\<key_id>.cfvakey \\
        --password recipient-a --out D:\\received\\report.txt

口令也可省略，由终端通过隐藏输入询问。命令行口令可能出现在进程列表和
shell 历史中，正式使用请优先交互输入。
"""

from __future__ import annotations

import argparse
import getpass
import sys
from pathlib import Path

from ..config import AppPaths
from ..errors import AppError
from . import keyfiles
from .authority import AbeAuthority
from .errors import ABEError
from .schema import AttributeSchema, SenderCondition
from .service import AbeService
from .store import AbeStore

_CLI_NAME = "python -m campus_file_verify.abe.cli"


def _common_parent() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "--data-dir",
        type=Path,
        default=None,
        metavar="DIR",
        help="数据目录（默认：项目 data 或环境变量 CAMPUS_FILE_VERIFY_DATA_DIR）",
    )
    common.add_argument(
        "--abe-data-dir",
        type=Path,
        default=None,
        metavar="DIR",
        help="ABE 数据目录（默认：数据目录/abe 或 CAMPUS_FILE_VERIFY_ABE_DATA_DIR）",
    )
    common.add_argument(
        "--distribution-dir",
        type=Path,
        default=None,
        metavar="DIR",
        help="共享分发目录（默认：数据目录/distribution 或 CAMPUS_FILE_VERIFY_DIST_DIR）",
    )
    return common


def _build_parser() -> argparse.ArgumentParser:
    common = _common_parent()
    parser = argparse.ArgumentParser(
        prog=_CLI_NAME,
        description="面向文件安全的管理与验证系统：ABE 安全分发命令行",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    init_parser = subparsers.add_parser(
        "init",
        parents=[common],
        help="初始化 ABE 属性权威系统",
    )
    init_parser.add_argument("--password", default=None, help="管理员口令（省略时交互询问）")
    init_parser.add_argument(
        "--schema",
        type=Path,
        default=None,
        help="属性字典 JSON 文件（省略时使用内置演示字典）",
    )

    issue_parser = subparsers.add_parser(
        "issue",
        parents=[common],
        help="为接收者签发并导出受口令保护的密钥文件",
    )
    issue_parser.add_argument("--recipient", required=True, help="接收者伪标识")
    issue_parser.add_argument(
        "--attr",
        action="append",
        default=[],
        metavar="名称=值",
        help="接收者已核验的属性，可重复；缺失维度只保留 ANY 分支",
    )
    issue_parser.add_argument("--out", type=Path, default=None, help="密钥文件导出路径")
    issue_parser.add_argument("--admin-password", default=None, help="管理员口令")
    issue_parser.add_argument("--export-password", default=None, help="密钥文件导入口令")

    import_public_parser = subparsers.add_parser(
        "import-public",
        parents=[common],
        help="导入 AA 导出的 pk.json 与 schema.json，进入发送者模式",
    )
    import_public_parser.add_argument("--pk", type=Path, required=True, help="AA 导出的 pk.json")
    import_public_parser.add_argument(
        "--schema",
        type=Path,
        required=True,
        help="AA 导出的 schema.json",
    )
    import_public_parser.add_argument(
        "--overwrite",
        action="store_true",
        help="覆盖本机已有公开参数（不会生成或删除主私钥）",
    )

    export_public_parser = subparsers.add_parser(
        "export-public",
        parents=[common],
        help="导出当前公开参数，供发送者独立使用",
    )
    export_public_parser.add_argument(
        "--pk-out", type=Path, required=True, help="公钥输出文件"
    )
    export_public_parser.add_argument(
        "--schema-out", type=Path, required=True, help="属性字典输出文件"
    )
    export_public_parser.add_argument(
        "--overwrite",
        action="store_true",
        help="覆盖已存在的输出文件",
    )

    publish_parser = subparsers.add_parser(
        "publish",
        parents=[common],
        help="按发送条件加密本地文件并发布密文包",
    )
    publish_parser.add_argument("--file", type=Path, required=True, help="待发布文件")
    publish_parser.add_argument(
        "--condition",
        action="append",
        default=[],
        metavar="属性名=具体值",
        help="每个受限属性维度一个条件，可重复；未列出的维度视为不限",
    )
    publish_parser.add_argument(
        "--confirm-all-unrestricted",
        action="store_true",
        help="确认允许所有属性维度不限（仅当没有 --condition 时需要）",
    )

    subparsers.add_parser(
        "list",
        parents=[common],
        help="仅显示密文包公开字段",
    )

    decrypt_parser = subparsers.add_parser(
        "decrypt",
        parents=[common],
        help="使用接收者密钥解密密文包并保存文件",
    )
    decrypt_parser.add_argument("--package", type=Path, required=True, help="密文包路径")
    decrypt_parser.add_argument("--key-file", type=Path, required=True, help="接收者密钥文件")
    decrypt_parser.add_argument("--password", default=None, help="密钥文件口令")
    decrypt_parser.add_argument("--out", type=Path, required=True, help="输出文件路径")

    return parser


def _build_paths(args: argparse.Namespace) -> AppPaths:
    data_dir = getattr(args, "data_dir", None)
    abe_dir = getattr(args, "abe_data_dir", None)
    distribution = getattr(args, "distribution_dir", None)
    if data_dir is not None:
        return AppPaths(data_dir, abe_dir, distribution)
    base = AppPaths.default()
    return AppPaths(
        base.data_dir,
        abe_dir or base.abe_data_dir,
        distribution or base.distribution_dir,
    )


def _components(args: argparse.Namespace):
    paths = _build_paths(args)
    store = AbeStore(paths.abe_db_path)
    store.initialize()
    authority = AbeAuthority(paths, store)
    service = AbeService(paths, store, authority)
    return paths, store, authority, service


def _password(
    provided: str | None,
    prompt: str,
    *,
    confirm: bool = False,
) -> str:
    if provided is not None:
        if not provided:
            raise ValueError("口令不能为空。")
        return provided
    if not sys.stdin.isatty():
        raise ValueError("非交互环境请在命令行提供口令参数。")
    first = getpass.getpass(prompt)
    if not first:
        raise ValueError("口令不能为空。")
    if confirm:
        second = getpass.getpass("再次输入口令：")
        if first != second:
            raise ValueError("两次输入的口令不一致。")
    return first


def _parse_assignments(items: list[str], label: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for item in items:
        if "=" not in item:
            raise ValueError(f"{label}必须采用“名称=值”格式：{item}")
        name, value = item.split("=", 1)
        name = name.strip()
        if not name:
            raise ValueError(f"{label}名称不能为空：{item}")
        if not value.strip():
            raise ValueError(f"{label}值不能为空：{item}")
        if name in result:
            raise ValueError(f"{label}重复：{name}")
        result[name] = value
    return result


def _print_audit_warning(audit_saved: bool, audit_error: str) -> None:
    if not audit_saved:
        print(f"警告：审计记录未保存。{audit_error}", file=sys.stderr)


def _run_init(args: argparse.Namespace) -> int:
    password = _password(args.password, "管理员口令：", confirm=True)
    schema = None
    if args.schema is not None:
        schema = AttributeSchema.load(args.schema)
    paths, _store, authority, _service = _components(args)
    result = authority.initialize(password, schema=schema)
    print("ABE 系统初始化完成。")
    print(f"ABE 数据目录：{paths.abe_data_dir}")
    print(f"属性字典版本：{result.context.schema_version}")
    print(f"参数指纹：{result.context.params_id}")
    print(f"公钥文件：{result.pk_path}")
    _print_audit_warning(result.audit_saved, result.audit_error)
    return 0


def _run_issue(args: argparse.Namespace) -> int:
    attributes = _parse_assignments(args.attr, "接收者属性")
    admin_password = _password(
        args.admin_password, "管理员口令："
    )
    export_password = _password(
        args.export_password, "接收者密钥导入口令：", confirm=True
    )
    _paths, _store, authority, _service = _components(args)
    result = authority.issue_recipient_key(
        args.recipient,
        attributes,
        admin_password,
        export_password,
        output_path=args.out,
    )
    print("接收者密钥签发完成。")
    print(f"密钥 ID：{result.key_id}")
    print(f"接收者伪标识：{result.recipient_id}")
    print(f"密钥文件：{result.key_file_path}")
    _print_audit_warning(result.audit_saved, result.audit_error)
    return 0


def _run_import_public(args: argparse.Namespace) -> int:
    _paths, _store, authority, _service = _components(args)
    context = authority.import_public_parameters(
        args.pk,
        args.schema,
        overwrite=args.overwrite,
    )
    print("ABE 公开参数导入完成（发送者模式）。")
    print(f"参数指纹：{context.params_id}")
    print(f"属性字典版本：{context.schema.version}")
    print("本数据目录不包含主私钥，不能签发接收者密钥。")
    return 0


def _run_export_public(args: argparse.Namespace) -> int:
    _paths, _store, authority, _service = _components(args)
    pk_path = authority.export_public_key(args.pk_out, overwrite=args.overwrite)
    schema_path = authority.export_schema(
        args.schema_out,
        overwrite=args.overwrite,
    )
    context = authority.load_public_context()
    print("ABE 公开参数导出完成。")
    print(f"公钥文件：{pk_path}")
    print(f"属性字典文件：{schema_path}")
    print(f"参数指纹：{context.params_id}")
    print(f"属性字典版本：{context.schema.version}")
    return 0


def _run_publish(args: argparse.Namespace) -> int:
    conditions = _parse_assignments(args.condition, "发送条件")
    _paths, _store, _authority, service = _components(args)
    context = service.public_context()
    condition = SenderCondition.from_mapping(context.schema, conditions)
    result = service.publish(
        args.file,
        condition,
        distribution_dir=args.distribution_dir,
        confirm_all_unrestricted=args.confirm_all_unrestricted,
    )
    print("密文包发布完成。")
    print(f"包 ID：{result.package_id}")
    print(f"包文件：{result.package_path}")
    print(f"公开文件名：{result.file_name}")
    if result.required_attribute_names:
        print("公开受限属性名称：" + "、".join(result.required_attribute_names))
    else:
        print("公开受限属性名称：（无，所有维度不限）")
    _print_audit_warning(result.audit_saved, result.audit_error)
    return 0


def _run_list(args: argparse.Namespace) -> int:
    _paths, _store, _authority, service = _components(args)
    result = service.list_packages(distribution_dir=args.distribution_dir)
    if not result.packages:
        print("暂无有效密文包。")
    else:
        print("包 ID\t公开文件名\t受限属性名称")
        for package in result.packages:
            names = "、".join(package.required_attribute_names) or "（无）"
            print(f"{package.package_id}\t{package.file_name}\t{names}")
    if result.skipped_count:
        print(f"已跳过 {result.skipped_count} 个无法识别的文件。", file=sys.stderr)
    _print_audit_warning(result.audit_saved, result.audit_error)
    return 0


def _run_decrypt(args: argparse.Namespace) -> int:
    password = _password(args.password, "密钥文件口令：")
    recipient_key = keyfiles.load_recipient_key(args.key_file, password)
    _paths, _store, _authority, service = _components(args)
    result = service.decrypt(
        args.package,
        recipient_key,
        args.out,
    )
    print("解密完成。")
    print(f"输出文件：{result.output_path}")
    print(f"已验证原文件名：{result.file_name}")
    print(f"原文件大小：{result.original_size} 字节")
    _print_audit_warning(result.audit_saved, result.audit_error)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "init":
            return _run_init(args)
        if args.command == "issue":
            return _run_issue(args)
        if args.command == "import-public":
            return _run_import_public(args)
        if args.command == "export-public":
            return _run_export_public(args)
        if args.command == "publish":
            return _run_publish(args)
        if args.command == "list":
            return _run_list(args)
        if args.command == "decrypt":
            return _run_decrypt(args)
    except (ABEError, AppError, OSError, ValueError) as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 1
    except Exception as exc:  # pragma: no cover - 仅意外环境/程序错误
        print(f"错误：发生意外错误（{type(exc).__name__}）。", file=sys.stderr)
        return 2
    parser.error("未知命令。")


if __name__ == "__main__":
    raise SystemExit(main())
