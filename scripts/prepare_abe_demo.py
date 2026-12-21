"""生成 ABE 安全分发演示数据（仅课程演示，口令公开）。

默认生成到项目根目录的 ``demo-data/``。该目录包含：
- AA 数据目录、发送者模式数据目录、接收者数据目录；
- 公开参数 ``public/pk.json``、``schema.json``；
- 用于新信任流程的 ``public/aa-signing.pub.pem``、``public-parameters.json``
  和演示发送者公钥 ``public/sender-signing.pub.pem``；
- 3 个接收者密钥文件 ``keys/A.cfvakey`` 等；
- 同一文件的 3 个不同条件 v2 签名密文包 ``distribution/*.cfvabe``；
- 已预置演示发送者公钥为可信联系人的接收者目录；
- 一份演示说明 README。

目标目录非空时拒绝执行，不删除已有文件。
"""

from __future__ import annotations

import argparse
import shutil
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from campus_file_verify.abe.keyfiles import load_recipient_key
from campus_file_verify.abe.schema import SenderCondition
from campus_file_verify.bootstrap import build_application
from campus_file_verify.config import AppPaths

ADMIN_PASSWORD = "demo-admin-2026"
KEY_PASSWORDS = {
    "A": "demo-a-key-2026",
    "B": "demo-b-key-2026",
    "C": "demo-c-key-2026",
}
ATTRIBUTES = {
    "A": {
        "学校": "JNU",
        "学院": "计算机学院",
        "培养阶段": "研究生",
        "专业": "密码学",
    },
    "B": {
        "学校": "JNU",
        "学院": "计算机学院",
        "培养阶段": "研究生",
        "专业": "软件工程",
    },
    "C": {
        "学校": "JNU",
        "学院": "计算机学院",
        "培养阶段": "本科",
        "专业": "密码学",
    },
}
CONDITIONS = {
    "01": {
        "学校": "JNU",
        "学院": "计算机学院",
        "培养阶段": "研究生",
        "专业": None,
    },
    "02": {
        "学校": "JNU",
        "学院": "计算机学院",
        "培养阶段": "研究生",
        "专业": "密码学",
    },
    "03": {
        "学校": "JNU",
        "学院": "网络空间安全学院",
        "培养阶段": None,
        "专业": None,
    },
}


def _maybe_relative(path: Path, root: Path) -> str:
    try:
        return str(path.relative_to(root))
    except ValueError:
        return str(path)


def _readme(target: Path) -> str:
    root = _maybe_relative(target, PROJECT_ROOT)
    lines = [
        "# ABE 安全分发演示数据",
        "",
        "> 仅用于课程演示。口令公开、密钥为演示密钥，禁止用于真实机密文件。",
        "",
        "## 快速启动",
        "",
        "优先双击项目脚本（脚本会优先使用已构建的 Windows 可执行程序）：",
        "",
        "```powershell",
        "..\\scripts\\run_aa_demo.cmd",
        "..\\scripts\\run_sender_demo.cmd",
        "..\\scripts\\run_receiver_demo.cmd",
        "```",
        "",
        "也可在源码环境中直接启动：",
        "",
        "```powershell",
        f".\\.venv\\Scripts\\python.exe -m campus_file_verify --data-dir {root}\\aa --distribution-dir {root}\\distribution",
        f".\\.venv\\Scripts\\python.exe -m campus_file_verify --data-dir {root}\\sender --distribution-dir {root}\\distribution",
        f".\\.venv\\Scripts\\python.exe -m campus_file_verify --data-dir {root}\\receiver --distribution-dir {root}\\distribution",
        "```",
        "",
        "## 0.4.0 版本、凭证与签收演示",
        "",
        "- 版本历史：AA 数据目录中的逻辑文件 `课程定稿.txt` 已有两个版本（初稿、定稿）"
        "和两份加密历史快照。打开主窗口右上角“文件工作台”，可查看、验证、恢复"
        "历史版本，也可“安全发送此版本…”进入 ABE 发布页。",
        f"- 独立离线验证凭证：`{root}\\credentials\\课程定稿.cfvverify`。"
        f"在“验证凭证…”中选择 `{root}\\files\\课程定稿.txt` 和 "
        f"`{root}\\public\\sender-signing.pub.pem` 即可验证。凭证不携带公钥；"
        "验证者必须独立提供可信公钥。",
        f"- 数字签收回执：`{root}\\receipts\\A-包01.cfvreceipt` 已由接收者 A 的本地"
        "签名密钥生成，并已导入 AA 发送端的签收记录。接收者 A 的签收公钥为 "
        f"`{root}\\public\\receiver-A-signing.pub.pem`。回执只表示接收者确认成功"
        "解密，不代表已阅读，也不是可信时间戳。",
        "- 接收者 A 已领取包 01，解密文件在 `files\\接收者领取演示\\` 下；"
        "可在 AA 的 ABE 窗口“历史/签收”页查看回执。",
        "",
        "## 口令与密钥",
        "",
        f"- AA 管理员口令：`{ADMIN_PASSWORD}`",
        "- 接收者密钥导入口令：",
        f"  - A：`{KEY_PASSWORDS['A']}`",
        f"  - B：`{KEY_PASSWORDS['B']}`",
        f"  - C：`{KEY_PASSWORDS['C']}`",
        f"- 接收者密钥文件：`{root}\\keys\\A.cfvakey`、`B.cfvakey`、`C.cfvakey`",
        f"- 旧版兼容公开参数：`{root}\\public\\pk.json`、`schema.json`",
        f"- AA 验签公钥：`{root}\\public\\aa-signing.pub.pem`",
        f"- AA 签名公开参数清单：`{root}\\public\\public-parameters.json`",
        f"- 演示发送者签名公钥：`{root}\\public\\sender-signing.pub.pem`",
        "",
        "## 接收者属性",
        "",
        "| 接收者 | 学校 | 学院 | 培养阶段 | 专业 |",
        "|---|---|---|---|---|",
    ]
    for name, attrs in ATTRIBUTES.items():
        lines.append(
            f"| {name} | {attrs['学校']} | {attrs['学院']} | "
            f"{attrs['培养阶段']} | {attrs['专业']} |"
        )
    lines += [
        "",
        "## 演示密文包",
        "",
        "三个密文包使用同一份源文件 `files\\课程定稿.txt`：",
        "",
        "| 包 ID | 公开受限条件（概念） | A | B | C |",
        "|---|---|---|---|---|",
        "| `01010101010101010101010101010101` | 学校=JNU∧学院=计算机学院∧培养阶段=研究生；专业不限 | 可解密 | 可解密 | 失败 |",
        "| `02020202020202020202020202020202` | 学校=JNU∧学院=计算机学院∧培养阶段=研究生∧专业=密码学 | 可解密 | 失败 | 失败 |",
        "| `03030303030303030303030303030303` | 学校=JNU∧学院=网络空间安全学院；其余不限 | 失败 | 失败 | 失败 |",
        "",
        "三个密文包为 v2 发送者签名包。列表中显示公开文件名、签名格式（v2 带签名或 v1 未签名）、受限属性名称和包标识；签名者身份、签名值以及（自定义公开显示名时的）原文件名只在加密清单中，需使用接收者密钥解密后才可见。",
        "",
        "接收者目录已预置演示发送者公钥为可信；发送者目录已预置 AA 验签公钥并导入了 AA 签名公开参数清单。请勿将演示信任配置或公开口令用于真实数据。",
        "",
        "## 角色目录",
        "",
        f"- `{root}\\aa`：属性权威数据目录，含演示 msk、已签发密钥记录、RSA 本地签名密钥、演示登记记录和独立 AA 签名密钥。",
        f"- `{root}\\sender`：仅签名公开参数（无 msk），已信任演示 AA 并导入签名清单，用于演示发送者模式。",
        f"- `{root}\\receiver`：没有 ABE 系统/公开参数的接收者数据目录；已信任演示发送者公钥，导入 `keys` 中的密钥即可领取并验证发送者签名。",
        "",
        "详细演示步骤见 `../docs/abe-demo-script.md`（默认输出路径时）；用户手册见 `../docs/abe-user-guide.md`。",
        "",
        "## 说明",
        "",
        "- 演示密钥/口令是公开信息，不代表真实安全部署。",
        "- 源文件、AA 数据目录、发送者和接收者目录均为本地离线演示用途。",
        "- 演示数据由 `scripts/prepare_abe_demo.py` 生成；若需重新生成，请先选择新的输出目录。",
        "",
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="生成 ABE 安全分发课程演示数据")
    parser.add_argument(
        "--output",
        type=Path,
        default=PROJECT_ROOT / "demo-data",
        help="演示数据输出目录（默认：项目根目录/demo-data）",
    )
    args = parser.parse_args(argv)
    target = args.output.expanduser().resolve()
    if target.exists() and any(target.iterdir()):
        print(f"目标目录非空，拒绝覆盖：{target}", file=sys.stderr)
        return 1
    target.mkdir(parents=True, exist_ok=True)
    files_dir = target / "files"
    public_dir = target / "public"
    keys_dir = target / "keys"
    distribution = target / "distribution"
    credentials_dir = target / "credentials"
    receipts_dir = target / "receipts"
    for directory in (
        files_dir,
        public_dir,
        keys_dir,
        distribution,
        credentials_dir,
        receipts_dir,
    ):
        directory.mkdir(parents=True, exist_ok=True)

    course_file = files_dir / "课程定稿.txt"
    course_file.write_text(
        "JNU 软件安全课程演示文件。\n"
        "这是用于演示文件版本历史的初稿内容。\n",
        encoding="utf-8",
    )
    report_file = files_dir / "实验报告.txt"
    report_file.write_text(
        "JNU 文件核对演示实验报告。\n"
        "用于演示原有登记、签名和核对功能。\n",
        encoding="utf-8",
    )

    aa_paths = AppPaths(target / "aa", distribution_dir=distribution)
    aa_app = build_application(aa_paths)
    aa_app.abe.authority.initialize(ADMIN_PASSWORD)
    aa_app.registration_service.register_file(course_file, note="演示初稿")
    course_file.write_text(
        "JNU 软件安全课程演示文件。\n"
        "这是用于 ABE 安全分发演示的课程定稿内容。\n",
        encoding="utf-8",
    )
    aa_app.registration_service.register_file(
        course_file,
        note="定稿：用于 ABE 分发和版本恢复演示",
    )
    aa_app.registration_service.register_file(report_file, note="实验报告定稿")
    credential_result = aa_app.credential_service.issue_file(
        course_file,
        credentials_dir / "课程定稿.cfvverify",
    )

    for name, attributes in ATTRIBUTES.items():
        issued = aa_app.abe.authority.issue_recipient_key(
            name,
            attributes,
            ADMIN_PASSWORD,
            KEY_PASSWORDS[name],
        )
        shutil.copy2(issued.key_file_path, keys_dir / f"{name}.cfvakey")

    aa_app.abe.authority.export_public_key(public_dir / "pk.json")
    aa_app.abe.authority.export_schema(public_dir / "schema.json")
    aa_app.abe.authority.export_aa_signing_public_key(
        public_dir / "aa-signing.pub.pem"
    )
    aa_app.abe.authority.export_signed_public_parameters(
        public_dir / "public-parameters.json"
    )
    aa_app.key_manager.export_active_public_key(
        public_dir / "sender-signing.pub.pem"
    )

    context = aa_app.abe.service.public_context()
    published = []
    for package_index, (prefix, condition) in enumerate(
        CONDITIONS.items(),
        start=1,
    ):
        condition_obj = SenderCondition.from_mapping(context.schema, condition)
        package_id = bytes([package_index]) * 16
        published.append(
            aa_app.abe.service.publish(
                course_file,
                condition_obj,
                distribution_dir=distribution,
                package_id=package_id,
                created_at=f"2026-12-20 12:0{package_index}:00",
            )
        )

    sender_paths = AppPaths(target / "sender", distribution_dir=distribution)
    sender_app = build_application(sender_paths)
    sender_app.abe.service.import_trusted_public_key(
        public_dir / "aa-signing.pub.pem",
        role="aa",
        label="演示 AA",
    )
    sender_app.abe.authority.import_signed_public_parameters(
        public_dir / "public-parameters.json"
    )
    receiver_paths = AppPaths(target / "receiver", distribution_dir=distribution)
    receiver_app = build_application(receiver_paths)
    receiver_app.abe.service.import_trusted_public_key(
        public_dir / "sender-signing.pub.pem",
        role="sender",
        label="演示发送者",
    )

    # 接收者 A 领取第一个密文包并主动生成签收回执；回执只证明接收者完成了
    # 成功解密，不代表已阅读，也不代表可信时间戳。
    recipient_key = load_recipient_key(
        keys_dir / "A.cfvakey",
        KEY_PASSWORDS["A"],
    )
    claimed_dir = files_dir / "接收者领取演示"
    claimed_dir.mkdir(parents=True, exist_ok=True)
    decrypted = receiver_app.abe.service.decrypt(
        published[0].package_path,
        recipient_key,
        claimed_dir / "包01-接收者A-解密.txt",
        require_signed=True,
    )
    receipt_path = receipts_dir / "A-包01.cfvreceipt"
    receiver_app.abe.service.issue_receipt_file(decrypted, receipt_path)
    receiver_app.key_manager.export_active_public_key(
        public_dir / "receiver-A-signing.pub.pem"
    )
    aa_app.abe.service.import_trusted_public_key(
        public_dir / "receiver-A-signing.pub.pem",
        role="recipient",
        label="演示接收者 A",
    )
    aa_app.abe.service.import_receipt(receipt_path)

    (target / "README.md").write_text(_readme(target), encoding="utf-8")
    print(f"演示数据已生成：{target}")
    print(f"AA 管理员口令：{ADMIN_PASSWORD}")
    for name in ("A", "B", "C"):
        print(f"{name} 密钥口令：{KEY_PASSWORDS[name]}")
    print(f"分发目录：{distribution}")
    print(f"验证凭证：{credential_result.path}")
    print(f"签收回执：{receipt_path}")
    print(f"接收者 A 签收公钥：{public_dir / 'receiver-A-signing.pub.pem'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
