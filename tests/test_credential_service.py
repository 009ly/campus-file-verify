"""凭证签发、文件校验、错误公钥与跨目录离线验证测试。"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from campus_file_verify import credential_cli
from campus_file_verify import verification_credentials as credential_format
from campus_file_verify.config import AppPaths
from campus_file_verify.credential_service import CredentialService
from campus_file_verify.crypto import generate_key_pair
from campus_file_verify.errors import (
    CredentialSignatureError,
    CredentialTrustError,
)
from campus_file_verify.signing import RsaSigner


def _signer() -> RsaSigner:
    return RsaSigner.from_private_key(generate_key_pair())


def _write_public_key(signer: RsaSigner, path: Path) -> Path:
    path.write_bytes(signer.public_key_pem.encode("ascii"))
    return path


def test_credential_issue_verify_cross_directory_and_file_change(
    tmp_path: Path,
) -> None:
    signer = _signer()
    source = tmp_path / "work" / "report.txt"
    source.parent.mkdir()
    source.write_bytes(b"offline credential content\n")
    service = CredentialService(signer_provider=lambda: signer)
    credential_path = tmp_path / "report.cfvverify"
    issued = service.issue_file(source, credential_path)
    assert issued.credential.file_sha256 == issued.source_sha256
    assert issued.credential.file_name == "report.txt"
    assert issued.credential.file_size == source.stat().st_size
    assert credential_path.is_file()
    raw = credential_path.read_bytes()
    assert b"BEGIN PUBLIC KEY" not in raw
    assert b"offline credential content" not in raw

    # 跨目录：验证端不需要签发端的数据目录或签名私钥，只需要凭证、文件和独立可信公钥。
    offline_dir = tmp_path / "offline"
    offline_dir.mkdir()
    copied_file = offline_dir / "upload.txt"
    copied_file.write_bytes(source.read_bytes())
    copied_credential = offline_dir / "received.cfvverify"
    copied_credential.write_bytes(raw)
    public_key = _write_public_key(signer, offline_dir / "signer.pub.pem")
    verifier = CredentialService()
    verified = verifier.verify_file(copied_credential, copied_file, public_key)
    assert verified.ok
    assert verified.file_exists and verified.size_matches and verified.sha256_matches
    assert verified.credential.signer_key_id == signer.key_id
    assert verified.trusted_public_key_id == signer.key_id

    source.write_bytes(b"changed after issuance\n")
    changed = verifier.verify_file(copied_credential, source, public_key)
    assert changed.file_exists
    assert not changed.ok
    assert changed.actual_size == source.stat().st_size
    assert changed.actual_sha256 != verified.credential.file_sha256


def test_credential_requires_matching_independent_public_key(
    tmp_path: Path,
) -> None:
    signer = _signer()
    other_signer = _signer()
    source = tmp_path / "report.txt"
    source.write_bytes(b"credential trust test\n")
    service = CredentialService(signer_provider=lambda: signer)
    credential_path = tmp_path / "report.cfvverify"
    service.issue_file(source, credential_path)
    good_key = _write_public_key(signer, tmp_path / "good.pub.pem")
    wrong_key = _write_public_key(other_signer, tmp_path / "wrong.pub.pem")

    verifier = CredentialService()
    assert verifier.verify_file(credential_path, source, good_key).ok
    with pytest.raises(CredentialTrustError):
        verifier.verify_file(credential_path, source, wrong_key)


def test_credential_tampering_signature_detected(tmp_path: Path) -> None:
    signer = _signer()
    source = tmp_path / "report.txt"
    source.write_bytes(b"credential tamper test\n")
    service = CredentialService(signer_provider=lambda: signer)
    credential_path = tmp_path / "report.cfvverify"
    issued = service.issue_file(source, credential_path)
    public_key = _write_public_key(signer, tmp_path / "signer.pub.pem")

    data = json.loads(credential_path.read_text(encoding="utf-8"))
    data["file_name"] = "renamed.txt"
    tampered = tmp_path / "tampered.cfvverify"
    tampered.write_bytes(credential_format.canonical_json_bytes(data))
    with pytest.raises(CredentialSignatureError):
        CredentialService().verify_file(tampered, source, public_key)

    missing = tmp_path / "absent.txt"
    missing_result = CredentialService().verify_file(
        credential_path, missing, public_key
    )
    assert missing_result.file_exists is False
    assert not missing_result.ok
    assert issued.credential.signer_key_id == signer.key_id


def test_credential_cli_issue_and_verify_without_data_directory(
    tmp_path: Path, capsys
) -> None:
    data_paths = AppPaths(tmp_path / "data")
    source = tmp_path / "cli-report.txt"
    source.write_bytes(b"credential cli content\n")
    public_key_file = tmp_path / "signer.pub.pem"
    credential_file = tmp_path / "cli-report.cfvverify"

    assert credential_cli.main(
        [
            "export-public-key",
            "--data-dir",
            str(data_paths.data_dir),
            "--out",
            str(public_key_file),
        ]
    ) == 0
    assert public_key_file.is_file()
    assert "签名公钥已导出" in capsys.readouterr().out

    assert credential_cli.main(
        [
            "issue",
            "--data-dir",
            str(data_paths.data_dir),
            "--file",
            str(source),
            "--out",
            str(credential_file),
        ]
    ) == 0
    assert credential_file.is_file()
    assert "文件验证凭证签发完成" in capsys.readouterr().out

    assert credential_cli.main(
        [
            "verify",
            "--credential",
            str(credential_file),
            "--file",
            str(source),
            "--trusted-public-key",
            str(public_key_file),
        ]
    ) == 0
    verify_output = capsys.readouterr().out
    assert "凭证签名验证：通过" in verify_output
    assert "结论：验证通过" in verify_output

    wrong_key = RsaSigner.from_private_key(generate_key_pair())
    wrong_public = tmp_path / "wrong.pub.pem"
    wrong_public.write_bytes(wrong_key.public_key_pem.encode("ascii"))
    assert credential_cli.main(
        [
            "verify",
            "--credential",
            str(credential_file),
            "--file",
            str(source),
            "--trusted-public-key",
            str(wrong_public),
        ]
    ) == 2
    assert "验证失败" in capsys.readouterr().err
