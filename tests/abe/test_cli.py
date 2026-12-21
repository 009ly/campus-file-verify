"""阶段 4–6：ABE 命令行最小完整流程测试。"""

from __future__ import annotations

from pathlib import Path

from campus_file_verify import keytool
from campus_file_verify.abe import cli


A_ARGS = [
    "--attr",
    "学校=JNU",
    "--attr",
    "学院=计算机学院",
    "--attr",
    "培养阶段=研究生",
    "--attr",
    "专业=密码学",
]


def test_cli_full_init_issue_publish_list_decrypt_flow(
    tmp_path: Path, capsys
) -> None:
    data_dir = tmp_path / "data"
    distribution = tmp_path / "dist"
    distribution.mkdir()
    source = tmp_path / "report.txt"
    source.write_bytes("CLI 中文内容\n".encode("utf-8"))
    key_file = tmp_path / "A.cfvakey"
    output = tmp_path / "received.txt"

    assert (
        cli.main(
            [
                "init",
                "--data-dir",
                str(data_dir),
                "--password",
                "admin-password",
            ]
        )
        == 0
    )
    capsys.readouterr()

    assert (
        cli.main(
            [
                "issue",
                "--data-dir",
                str(data_dir),
                "--recipient",
                "A",
                *A_ARGS,
                "--out",
                str(key_file),
                "--admin-password",
                "admin-password",
                "--export-password",
                "recipient-password",
            ]
        )
        == 0
    )
    assert key_file.is_file()
    capsys.readouterr()

    assert (
        cli.main(
            [
                "publish",
                "--data-dir",
                str(data_dir),
                "--file",
                str(source),
                "--condition",
                "学校=JNU",
                "--condition",
                "学院=计算机学院",
                "--condition",
                "培养阶段=研究生",
                "--distribution-dir",
                str(distribution),
            ]
        )
        == 0
    )
    packages = list(distribution.glob("*.cfvabe"))
    assert len(packages) == 1
    capsys.readouterr()

    assert (
        cli.main(
            [
                "list",
                "--data-dir",
                str(data_dir),
                "--distribution-dir",
                str(distribution),
            ]
        )
        == 0
    )
    list_output = capsys.readouterr().out
    assert "report.txt" in list_output
    assert "学校、学院、培养阶段" in list_output
    assert "JNU" not in list_output
    assert "password" not in list_output

    assert (
        cli.main(
            [
                "decrypt",
                "--data-dir",
                str(data_dir),
                "--package",
                str(packages[0]),
                "--key-file",
                str(key_file),
                "--password",
                "recipient-password",
                "--out",
                str(output),
            ]
        )
        == 0
    )
    assert output.read_bytes() == source.read_bytes()
    capsys.readouterr()

    # 错误口令只返回非零退出码，不产生输出文件。
    second_output = tmp_path / "wrong-password.txt"
    assert (
        cli.main(
            [
                "decrypt",
                "--data-dir",
                str(data_dir),
                "--package",
                str(packages[0]),
                "--key-file",
                str(key_file),
                "--password",
                "wrong",
                "--out",
                str(second_output),
            ]
        )
        == 1
    )
    assert not second_output.exists()


def test_cli_export_import_public_parameters_and_sender_only_publish(
    tmp_path: Path, capsys
) -> None:
    aa_data = tmp_path / "aa-data"
    sender_data = tmp_path / "sender-data"
    distribution = tmp_path / "dist"
    distribution.mkdir()
    pk_file = tmp_path / "pk.json"
    schema_file = tmp_path / "schema.json"
    source = tmp_path / "report.txt"
    source.write_text("sender-only CLI", encoding="utf-8")

    assert (
        cli.main(
            [
                "init",
                "--data-dir",
                str(aa_data),
                "--password",
                "admin-password",
            ]
        )
        == 0
    )
    capsys.readouterr()
    assert (
        cli.main(
            [
                "export-public",
                "--data-dir",
                str(aa_data),
                "--pk-out",
                str(pk_file),
                "--schema-out",
                str(schema_file),
            ]
        )
        == 0
    )
    assert pk_file.is_file()
    assert schema_file.is_file()
    capsys.readouterr()
    assert (
        cli.main(
            [
                "import-public",
                "--data-dir",
                str(sender_data),
                "--pk",
                str(pk_file),
                "--schema",
                str(schema_file),
            ]
        )
        == 0
    )
    assert (sender_data / "abe" / "pk.json").is_file()
    assert (sender_data / "abe" / "schema.json").is_file()
    assert not (sender_data / "abe" / "msk.enc").exists()
    capsys.readouterr()
    assert (
        cli.main(
            [
                "publish",
                "--data-dir",
                str(sender_data),
                "--file",
                str(source),
                "--condition",
                "学院=计算机学院",
                "--distribution-dir",
                str(distribution),
            ]
        )
        == 0
    )
    assert len(list(distribution.glob("*.cfvabe"))) == 1
    # 已有属性权威系统的数据目录不能降级为仅有公开参数模式。
    assert (
        cli.main(
            [
                "import-public",
                "--data-dir",
                str(aa_data),
                "--pk",
                str(pk_file),
                "--schema",
                str(schema_file),
                "--overwrite",
            ]
        )
        == 1
    )


def test_cli_signed_public_parameter_export_trust_and_import(
    tmp_path: Path, capsys
) -> None:
    aa_data = tmp_path / "aa-data"
    sender_data = tmp_path / "sender-data"
    aa_public = tmp_path / "aa-public.pem"
    manifest = tmp_path / "public-parameters.json"

    assert cli.main(
        ["init", "--data-dir", str(aa_data), "--password", "admin-password"]
    ) == 0
    assert cli.main(
        [
            "export-aa-public",
            "--data-dir",
            str(aa_data),
            "--out",
            str(aa_public),
        ]
    ) == 0
    assert aa_public.is_file()
    assert cli.main(
        [
            "export-signed-public",
            "--data-dir",
            str(aa_data),
            "--out",
            str(manifest),
        ]
    ) == 0
    assert manifest.is_file()
    assert cli.main(
        [
            "trust-aa",
            "--data-dir",
            str(sender_data),
            "--public-key",
            str(aa_public),
            "--label",
            "CLI AA",
        ]
    ) == 0
    assert cli.main(
        [
            "trust-list",
            "--data-dir",
            str(sender_data),
            "--role",
            "aa",
        ]
    ) == 0
    assert "CLI AA" in capsys.readouterr().out
    assert cli.main(
        [
            "import-signed-public",
            "--data-dir",
            str(sender_data),
            "--manifest",
            str(manifest),
        ]
    ) == 0
    import_output = capsys.readouterr().out
    assert "AA 签名者指纹" in import_output
    assert (sender_data / "abe" / "public-parameters.json").is_file()
    assert (sender_data / "abe" / "pk.json").is_file()
    assert not (sender_data / "abe" / "msk.enc").exists()


def test_cli_signed_publish_trust_sender_and_decrypt(tmp_path: Path, capsys) -> None:
    aa_data = tmp_path / "aa-data"
    receiver_data = tmp_path / "receiver-data"
    distribution = tmp_path / "dist"
    distribution.mkdir()
    source = tmp_path / "report.txt"
    source.write_bytes("CLI 签名内容\n".encode("utf-8"))
    key_file = tmp_path / "A.cfvakey"
    sender_public = tmp_path / "sender-public.pem"
    output = tmp_path / "received.txt"

    assert cli.main(
        ["init", "--data-dir", str(aa_data), "--password", "admin-password"]
    ) == 0
    assert cli.main(
        [
            "issue",
            "--data-dir",
            str(aa_data),
            "--recipient",
            "A",
            *A_ARGS,
            "--out",
            str(key_file),
            "--admin-password",
            "admin-password",
            "--export-password",
            "recipient-password",
        ]
    ) == 0
    assert cli.main(
        [
            "publish",
            "--data-dir",
            str(aa_data),
            "--file",
            str(source),
            "--condition",
            "学院=计算机学院",
            "--distribution-dir",
            str(distribution),
            "--signed",
            "--public-name",
            "公开文档.txt",
        ]
    ) == 0
    packages = list(distribution.glob("*.cfvabe"))
    assert len(packages) == 1

    assert (
        keytool.main(
            [
                "export-public",
                "--data-dir",
                str(aa_data),
                "--out",
                str(sender_public),
            ]
        )
        == 0
    )
    assert sender_public.is_file()
    assert cli.main(
        [
            "trust-sender",
            "--data-dir",
            str(receiver_data),
            "--public-key",
            str(sender_public),
            "--label",
            "CLI 发送者",
        ]
    ) == 0
    capsys.readouterr()
    assert cli.main(
        [
            "list",
            "--data-dir",
            str(receiver_data),
            "--distribution-dir",
            str(distribution),
        ]
    ) == 0
    list_output = capsys.readouterr().out
    assert "公开文档.txt" in list_output
    assert "v2 带签名" in list_output
    assert "report.txt" not in list_output

    assert cli.main(
        [
            "decrypt",
            "--data-dir",
            str(receiver_data),
            "--package",
            str(packages[0]),
            "--key-file",
            str(key_file),
            "--password",
            "recipient-password",
            "--out",
            str(output),
        ]
    ) == 0
    decrypt_output = capsys.readouterr().out
    assert output.read_bytes() == source.read_bytes()
    assert "已验证原文件名：report.txt" in decrypt_output
    assert "发送者签名状态：已验证身份" in decrypt_output
    assert "公开显示名：公开文档.txt" in decrypt_output


def test_cli_requires_confirmation_for_all_unrestricted(tmp_path: Path, capsys) -> None:
    data_dir = tmp_path / "data"
    distribution = tmp_path / "dist"
    distribution.mkdir()
    source = tmp_path / "report.txt"
    source.write_bytes(b"data")
    assert (
        cli.main(
            [
                "init",
                "--data-dir",
                str(data_dir),
                "--password",
                "admin-password",
            ]
        )
        == 0
    )
    capsys.readouterr()
    assert (
        cli.main(
            [
                "publish",
                "--data-dir",
                str(data_dir),
                "--file",
                str(source),
                "--distribution-dir",
                str(distribution),
            ]
        )
        == 1
    )
    assert list(distribution.iterdir()) == []
    assert (
        cli.main(
            [
                "publish",
                "--data-dir",
                str(data_dir),
                "--file",
                str(source),
                "--distribution-dir",
                str(distribution),
                "--confirm-all-unrestricted",
            ]
        )
        == 0
    )
    assert len(list(distribution.glob("*.cfvabe"))) == 1
