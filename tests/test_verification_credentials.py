"""`.cfvverify` 独立离线文件验证凭证格式与验签测试。"""

from __future__ import annotations

import json

import pytest

from campus_file_verify import verification_credentials as credentials
from campus_file_verify.crypto import generate_key_pair
from campus_file_verify.errors import (
    CredentialSignatureError,
    CredentialTrustError,
    CredentialValidationError,
)
from campus_file_verify.signing import RsaSigner


def _signer() -> RsaSigner:
    return RsaSigner.from_private_key(generate_key_pair())


def _credential(signer: RsaSigner | None = None, **overrides):
    values = {
        "file_name": "report.txt",
        "file_size": 123,
        "file_sha256": "b" * 64,
        "signer": signer or _signer(),
        "created_at": "2026-12-21T23:00:00+08:00",
        "credential_id": "d" * 32,
    }
    values.update(overrides)
    return credentials.build_credential(**values)


def test_credential_roundtrip_signature_and_no_embedded_public_key() -> None:
    signer = _signer()
    credential = _credential(signer)
    raw = credentials.credential_to_bytes(credential)
    parsed = credentials.parse_credential(raw)
    assert parsed == credential
    assert parsed.signer_key_id == signer.key_id
    assert parsed.signature.key_id == signer.key_id
    assert raw == credentials.canonical_json_bytes(json.loads(raw))
    data = json.loads(raw)
    assert "public_key_pem" not in data
    assert "public_key_pem" not in data["signature"]
    credentials.verify_credential_signature(parsed, signer.public_key_pem)


def test_credential_parser_rejects_tampering_unknown_fields_and_noncanonical() -> None:
    credential = _credential()
    pretty = json.dumps(
        credential.to_dict(), ensure_ascii=False, indent=2
    ).encode("utf-8")
    with pytest.raises(CredentialValidationError):
        credentials.parse_credential(pretty)

    data = credential.to_dict()
    data["unknown"] = "x"
    with pytest.raises(CredentialValidationError):
        credentials.parse_credential(credentials.canonical_json_bytes(data))

    data = credential.to_dict()
    data["version"] = 2
    with pytest.raises(CredentialValidationError):
        credentials.parse_credential(credentials.canonical_json_bytes(data))

    data = credential.to_dict()
    data["file_name"] = "../outside.txt"
    with pytest.raises(CredentialValidationError):
        credentials.parse_credential(credentials.canonical_json_bytes(data))

    data = credential.to_dict()
    data["signature"]["key_id"] = "e" * 64
    with pytest.raises(CredentialValidationError):
        credentials.parse_credential(credentials.canonical_json_bytes(data))


def test_credential_signature_binds_fields_and_independent_public_key() -> None:
    signer = _signer()
    credential = _credential(signer)

    data = credential.to_dict()
    data["file_sha256"] = "f" * 64
    tampered = credentials.parse_credential(credentials.canonical_json_bytes(data))
    with pytest.raises(CredentialSignatureError):
        credentials.verify_credential_signature(tampered, signer.public_key_pem)

    other = _signer()
    with pytest.raises(CredentialTrustError):
        credentials.verify_credential_signature(credential, other.public_key_pem)

    with pytest.raises(CredentialTrustError):
        credentials.verify_credential_signature(credential, "")


def test_credential_build_and_file_validation(tmp_path) -> None:
    with pytest.raises(CredentialValidationError):
        _credential(file_name="bad/name.txt")
    with pytest.raises(CredentialValidationError):
        _credential(file_size=-1)
    with pytest.raises(CredentialValidationError):
        _credential(file_sha256="short")
    with pytest.raises(CredentialValidationError):
        _credential(created_at="2026-12-21")

    credential = _credential()
    target = tmp_path / "report.cfvverify"
    credentials.write_credential_file(target, credential)
    original = target.read_bytes()
    with pytest.raises(FileExistsError):
        credentials.write_credential_file(target, credential)
    assert target.read_bytes() == original
    assert credentials.read_credential_file(target) == credential

    replacement = _credential(credential_id="e" * 32)
    credentials.write_credential_file(target, replacement, overwrite=True)
    assert credentials.read_credential_file(target) == replacement


def test_credential_parse_rejects_oversize_and_malformed_input() -> None:
    with pytest.raises(CredentialValidationError):
        credentials.parse_credential(b"not json")
    with pytest.raises(CredentialValidationError):
        credentials.parse_credential(b"{}")
    with pytest.raises(CredentialValidationError):
        credentials.parse_credential(
            b" " * (credentials.CREDENTIAL_MAX_BYTES + 1)
        )


def test_credential_sanitize_file_name() -> None:
    assert credentials.sanitize_file_name("DIR/report.txt") == "report.txt"
    assert credentials.sanitize_file_name("bad:name?.txt") == "bad_name_.txt"
    assert credentials.sanitize_file_name("..", fallback="fallback.bin") == "fallback.bin"
