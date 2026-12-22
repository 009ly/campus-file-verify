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

from ..cli_io import configure_utf8_stdio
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
    publish_parser.add_argument(
        "--signed",
        action="store_true",
        help="使用本机顶层签名密钥生成 v2 发送者签名包",
    )
    publish_parser.add_argument(
        "--public-name",
        default=None,
        help="v2 包的公开显示名；省略时使用原文件名",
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
    decrypt_parser.add_argument(
        "--allow-untrusted",
        action="store_true",
        help="对签名有效但发送者公钥未曾信任的 v2 包，以“未曾信任”状态继续",
    )
    decrypt_parser.add_argument(
        "--require-signed",
        action="store_true",
        help="仅本次严格模式：拒绝旧版未签名包和未信任签名者",
    )

    trust_aa_parser = subparsers.add_parser(
        "trust-aa",
        parents=[common],
        help="登记 AA 公开参数验签公钥为本地信任锚",
    )
    trust_aa_parser.add_argument(
        "--public-key", type=Path, required=True, help="AA 验签 RSA 公钥 PEM"
    )
    trust_aa_parser.add_argument("--label", default="", help="本地标签")

    trust_sender_parser = subparsers.add_parser(
        "trust-sender",
        parents=[common],
        help="登记发送者签名公钥为本地可信联系人",
    )
    trust_sender_parser.add_argument(
        "--public-key", type=Path, required=True, help="发送者签名 RSA 公钥 PEM"
    )
    trust_sender_parser.add_argument("--label", default="", help="本地标签")

    trust_recipient_parser = subparsers.add_parser(
        "trust-recipient",
        parents=[common],
        help="登记接收者签收公钥为可信联系人（用于验证签收回执）",
    )
    trust_recipient_parser.add_argument(
        "--public-key", type=Path, required=True, help="接收者签收 RSA 公钥 PEM"
    )
    trust_recipient_parser.add_argument("--label", default="", help="本地标签")

    trust_list_parser = subparsers.add_parser(
        "trust-list",
        parents=[common],
        help="列出本地可信签名公钥",
    )
    trust_list_parser.add_argument(
        "--role",
        choices=("aa", "sender", "recipient"),
        default=None,
        help="只列出指定角色",
    )

    import_signed_public_parser = subparsers.add_parser(
        "import-signed-public",
        parents=[common],
        help="用已信任 AA 公钥验证并导入签名公开参数清单",
    )
    import_signed_public_parser.add_argument(
        "--manifest", type=Path, required=True, help="AA 签名的 public-parameters.json"
    )
    import_signed_public_parser.add_argument(
        "--overwrite",
        action="store_true",
        help="显式替换本机已有公开参数",
    )

    export_signed_public_parser = subparsers.add_parser(
        "export-signed-public",
        parents=[common],
        help="由 AA 签发并导出已签名公开参数清单",
    )
    export_signed_public_parser.add_argument(
        "--out", type=Path, required=True, help="签名清单输出文件"
    )
    export_signed_public_parser.add_argument(
        "--overwrite",
        action="store_true",
        help="显式替换已有输出文件",
    )

    export_aa_public_parser = subparsers.add_parser(
        "export-aa-public",
        parents=[common],
        help="导出当前 AA 公开参数验签公钥",
    )
    export_aa_public_parser.add_argument(
        "--out", type=Path, required=True, help="AA 验签公钥 PEM 输出文件"
    )
    export_aa_public_parser.add_argument(
        "--overwrite",
        action="store_true",
        help="显式替换已有输出文件",
    )

    receipt_import_parser = subparsers.add_parser(
        "receipt-import",
        parents=[common],
        help="验证并导入接收者数字签收回执",
    )
    receipt_import_parser.add_argument(
        "--receipt", type=Path, required=True, help=".cfvreceipt 回执文件"
    )

    receipt_list_parser = subparsers.add_parser(
        "receipt-list",
        parents=[common],
        help="列出本地已导入并验证的签收回执",
    )
    receipt_list_parser.add_argument(
        "--limit", type=int, default=200, help="最多显示数量"
    )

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


def _components(args: argparse.Namespace, *, with_signer: bool = False):
    paths = _build_paths(args)
    if with_signer:
        from ..bootstrap import build_application

        application = build_application(paths)
        return (
            application.paths,
            application.abe.store,
            application.abe.authority,
            application.abe.service,
        )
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


def _print_result_warnings(result) -> None:
    _print_audit_warning(result.audit_saved, result.audit_error)
    if not bool(getattr(result, "history_saved", True)):
        print(
            "警告：本地分发历史未保存。"
            + str(getattr(result, "history_error", "")),
            file=sys.stderr,
        )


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
    _paths, _store, _authority, service = _components(
        args,
        with_signer=bool(getattr(args, "signed", False)),
    )
    context = service.public_context()
    condition = SenderCondition.from_mapping(context.schema, conditions)
    result = service.publish(
        args.file,
        condition,
        distribution_dir=args.distribution_dir,
        confirm_all_unrestricted=args.confirm_all_unrestricted,
        public_display_name=args.public_name,
    )
    print("密文包发布完成。")
    print(f"包 ID：{result.package_id}")
    print(f"包文件：{result.package_path}")
    print(f"公开文件名：{result.file_name}")
    if result.original_file_name and result.original_file_name != result.file_name:
        print(f"加密原文件名：{result.original_file_name}")
    if result.required_attribute_names:
        print("公开受限属性名称：" + "、".join(result.required_attribute_names))
    else:
        print("公开受限属性名称：（无，所有维度不限）")
    if result.envelope_version == 2:
        print(f"签名格式：v2 发送者签名包；签名者公钥：{result.signer_key_id}")
    else:
        print("签名格式：v1 旧版未签名包（未认证来源）")
    _print_result_warnings(result)
    return 0


def _run_list(args: argparse.Namespace) -> int:
    _paths, _store, _authority, service = _components(args)
    result = service.list_packages(distribution_dir=args.distribution_dir)
    if not result.packages:
        print("暂无可解析的密文包。")
    else:
        print("包 ID\t公开文件名\t签名格式\t受限属性名称")
        for package in result.packages:
            names = "、".join(package.required_attribute_names) or "（无）"
            auth = (
                "v2 带签名（解密时验签）"
                if package.envelope_version == 2
                else "v1 未签名旧版"
            )
            print(f"{package.package_id}\t{package.file_name}\t{auth}\t{names}")
    if result.skipped_count:
        print(f"已跳过 {result.skipped_count} 个无法解析的文件。", file=sys.stderr)
    _print_result_warnings(result)
    return 0


def _run_decrypt(args: argparse.Namespace) -> int:
    password = _password(args.password, "密钥文件口令：")
    recipient_key = keyfiles.load_recipient_key(args.key_file, password)
    _paths, _store, _authority, service = _components(args)
    result = service.decrypt(
        args.package,
        recipient_key,
        args.out,
        allow_untrusted_signer=args.allow_untrusted,
        require_signed=args.require_signed or None,
    )
    print("解密完成。")
    print(f"输出文件：{result.output_path}")
    print(f"已验证原文件名：{result.file_name}")
    if result.public_file_name and result.public_file_name != result.file_name:
        print(f"公开显示名：{result.public_file_name}")
    print(f"原文件大小：{result.original_size} 字节")
    status_text = {
        "trusted": "已验证身份（发送者公钥受信任）",
        "untrusted": "签名有效但公钥未曾信任（本次人工确认）",
        "unsigned": "旧版未签名，未认证发送者",
    }.get(result.signature_status, result.signature_status)
    print(f"发送者签名状态：{status_text}")
    if result.signer_key_id:
        print(f"签名者公钥：{result.signer_key_id}")
    _print_result_warnings(result)
    return 0


def _run_trust(args: argparse.Namespace, *, role: str) -> int:
    _paths, _store, _authority, service = _components(args)
    record = service.import_trusted_public_key(
        args.public_key,
        role=role,
        label=args.label,
    )
    role_text = {
        "aa": "AA 验签公钥",
        "sender": "发送者签名公钥",
        "recipient": "接收者签收公钥",
    }.get(role, "签名公钥")
    print(f"{role_text}已登记为可信。")
    print(f"公钥指纹：{record.key_id}")
    print(f"标签：{record.label}")
    return 0


def _run_trust_list(args: argparse.Namespace) -> int:
    _paths, _store, _authority, service = _components(args)
    records = service.list_trusted_public_keys(role=args.role)
    if not records:
        print("暂无本地可信签名公钥。")
        return 0
    print("角色\t标签\t公钥指纹\t状态\t登记时间")
    for record in records:
        role_text = {"aa": "AA", "sender": "发送者", "recipient": "接收者"}.get(
            record.role, record.role
        )
        status_text = "可信" if record.status == "trusted" else "已撤销"
        print(
            f"{role_text}\t{record.label}\t{record.key_id}\t"
            f"{status_text}\t{record.added_at}"
        )
    return 0


def _run_import_signed_public(args: argparse.Namespace) -> int:
    _paths, _store, authority, _service = _components(args)
    context = authority.import_signed_public_parameters(
        args.manifest,
        overwrite=args.overwrite,
    )
    print("已签名公开参数导入完成（发送者模式）。")
    print(f"参数指纹：{context.params_id}")
    print(f"属性字典版本：{context.schema.version}")
    print(f"AA 签名者指纹：{context.signer_key_id}")
    print(f"系统 ID：{context.system_id}")
    _print_audit_warning(context.audit_saved, context.audit_error)
    return 0


def _run_export_signed_public(args: argparse.Namespace) -> int:
    _paths, _store, authority, _service = _components(args)
    result = authority.export_signed_public_parameters(
        args.out,
        overwrite=args.overwrite,
    )
    print("已签名公开参数清单导出完成。")
    print(f"清单文件：{result.manifest_path}")
    print(f"AA 签名者指纹：{result.signer_key_id}")
    print(f"系统 ID：{result.system_id}")
    print("请另行导出并独立交付 AA 验签公钥。")
    _print_result_warnings(result)
    return 0


def _run_export_aa_public(args: argparse.Namespace) -> int:
    _paths, _store, authority, _service = _components(args)
    target = authority.export_aa_signing_public_key(
        args.out,
        overwrite=args.overwrite,
    )
    context = authority.load_public_context()
    print("AA 验签公钥导出完成。")
    print(f"公钥文件：{target}")
    print(f"AA 验签公钥指纹：{context.signer_key_id}")
    return 0


def _run_receipt_import(args: argparse.Namespace) -> int:
    _paths, _store, _authority, service = _components(args)
    result = service.import_receipt(args.receipt)
    print("签收回执已通过验证并导入。" if not result.duplicate else "签收回执此前已导入。")
    print(f"回执编号：{result.receipt.receipt_id}")
    print(f"密文包 ID：{result.receipt.package_id}")
    print(f"发送者公钥指纹：{result.receipt.sender_key_id}")
    print(f"接收者公钥指纹：{result.receipt.recipient_key_id}")
    print(f"签收结果：{result.receipt.result}")
    print(f"声明签收时间：{result.receipt.declared_at}")
    print(
        "本机发件摘要/发送者元数据交叉核对："
        + ("通过" if result.package_metadata_checked else "旧发件记录缺少元数据，未交叉核对")
    )
    _print_result_warnings(result)
    return 0


def _run_receipt_list(args: argparse.Namespace) -> int:
    _paths, _store, _authority, service = _components(args)
    records = service.list_receipts(limit=args.limit)
    if not records:
        print("暂无已导入并验证的签收回执。")
        return 0
    print("回执编号\t密文包 ID\t接收者公钥指纹\t声明签收时间\t导入时间")
    for record in records:
        print(
            f"{record.receipt_id}\t{record.package_id}\t"
            f"{record.recipient_key_id}\t{record.declared_at}\t"
            f"{record.imported_at}"
        )
    return 0


def main(argv: list[str] | None = None) -> int:
    configure_utf8_stdio()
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
        if args.command == "trust-aa":
            return _run_trust(args, role="aa")
        if args.command == "trust-sender":
            return _run_trust(args, role="sender")
        if args.command == "trust-recipient":
            return _run_trust(args, role="recipient")
        if args.command == "trust-list":
            return _run_trust_list(args)
        if args.command == "import-signed-public":
            return _run_import_signed_public(args)
        if args.command == "export-signed-public":
            return _run_export_signed_public(args)
        if args.command == "export-aa-public":
            return _run_export_aa_public(args)
        if args.command == "receipt-import":
            return _run_receipt_import(args)
        if args.command == "receipt-list":
            return _run_receipt_list(args)
    except (ABEError, AppError, OSError, ValueError) as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 1
    except Exception as exc:  # pragma: no cover - 仅意外环境/程序错误
        print(f"错误：发生意外错误（{type(exc).__name__}）。", file=sys.stderr)
        return 2
    parser.error("未知命令。")


if __name__ == "__main__":
    raise SystemExit(main())
