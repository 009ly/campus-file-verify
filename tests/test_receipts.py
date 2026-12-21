"""`.cfvreceipt` 格式、签名与严格解析测试。"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from campus_file_verify import receipts
from campus_file_verify.crypto import generate_key_pair, load_public_key
from campus_file_verify.errors import ReceiptSignatureError, ReceiptValidationError
from campus_file_verify.signing import RsaSigner


def _signer() -> RsaSigner:
    return RsaSigner.from_private_key(generate_key_pair())


def _receipt(signer: RsaSigner | None = None, **overrides):
    values = {
        "package_id": "a" * 32,
        "file_sha256": "b" * 64,
        "sender_key_id": "c" * 64,
        "recipient_signer": signer or _signer(),
        "declared_at": "2026-12-21T23:00:00+08:00",
        "receipt_id": "d" * 32,
    }
    values.update(overrides)
    return receipts.build_receipt(**values)


def test_receipt_roundtrip_canonical_json_and_signature() -> None:
    signer = _signer()
    receipt = _receipt(signer)
    raw = receipts.receipt_to_bytes(receipt)
    parsed = receipts.parse_receipt(raw)
    assert parsed == receipt
    assert receipt.result == "received"
    assert receipt.recipient_key_id == signer.key_id
    assert receipt.signature.key_id == signer.key_id
    assert raw == receipts.canonical_json_bytes(json.loads(raw))
    receipts.verify_receipt_signature(parsed, signer.public_key_pem)


def test_receipt_parser_rejects_noncanonical_or_unknown_fields() -> None:
    receipt = _receipt()
    pretty = json.dumps(receipt.to_dict(), ensure_ascii=False, indent=2).encode("utf-8")
    with pytest.raises(ReceiptValidationError):
        receipts.parse_receipt(pretty)

    data = receipt.to_dict()
    data["unexpected"] = "x"
    with pytest.raises(ReceiptValidationError):
        receipts.parse_receipt(receipts.canonical_json_bytes(data))

    data = receipt.to_dict()
    data["version"] = 2
    with pytest.raises(ReceiptValidationError):
        receipts.parse_receipt(receipts.canonical_json_bytes(data))

    data = receipt.to_dict()
    data["result"] = "read"
    with pytest.raises(ReceiptValidationError):
        receipts.parse_receipt(receipts.canonical_json_bytes(data))

    data = receipt.to_dict()
    data["signature"]["key_id"] = "e" * 64
    with pytest.raises(ReceiptValidationError):
        receipts.parse_receipt(receipts.canonical_json_bytes(data))

    data = receipt.to_dict()
    data["declared_at"] = "2026-12-21 23:00:00"
    with pytest.raises(ReceiptValidationError):
        receipts.parse_receipt(receipts.canonical_json_bytes(data))


def test_receipt_signature_binds_declared_fields_and_recipient_key() -> None:
    signer = _signer()
    receipt = _receipt(signer)

    data = receipt.to_dict()
    data["file_sha256"] = "f" * 64
    tampered = receipts.parse_receipt(receipts.canonical_json_bytes(data))
    with pytest.raises(ReceiptSignatureError):
        receipts.verify_receipt_signature(tampered, signer.public_key_pem)

    wrong_signer = _signer()
    with pytest.raises(ReceiptSignatureError):
        receipts.verify_receipt_signature(receipt, wrong_signer.public_key_pem)


def test_receipt_build_validates_fields_and_signer() -> None:
    with pytest.raises(ReceiptValidationError):
        _receipt(package_id="not-hex")
    with pytest.raises(ReceiptValidationError):
        _receipt(file_sha256="short")
    with pytest.raises(ReceiptValidationError):
        _receipt(declared_at="2026-12-21")
    with pytest.raises(ReceiptValidationError):
        _receipt(receipt_id="e" * 31)


def test_receipt_file_write_refuses_overwrite(tmp_path: Path) -> None:
    receipt = _receipt()
    target = tmp_path / "signed.cfvreceipt"
    receipts.write_receipt_file(target, receipt)
    original = target.read_bytes()
    with pytest.raises(FileExistsError):
        receipts.write_receipt_file(target, receipt)
    assert target.read_bytes() == original

    replacement = _receipt(receipt_id="e" * 32)
    receipts.write_receipt_file(target, replacement, overwrite=True)
    assert receipts.read_receipt_file(target) == replacement


def test_parse_receipt_rejects_oversize_and_malformed_input() -> None:
    with pytest.raises(ReceiptValidationError):
        receipts.parse_receipt(b"not json")
    with pytest.raises(ReceiptValidationError):
        receipts.parse_receipt(b"{}")
    with pytest.raises(ReceiptValidationError):
        receipts.parse_receipt(b" " * (receipts.RECEIPT_MAX_BYTES + 1))


def test_receipt_public_key_is_not_embedded() -> None:
    signer = _signer()
    receipt = _receipt(signer)
    data = receipt.to_dict()
    assert "public_key_pem" not in data
    assert "public_key_pem" not in data["signature"]
    # 接收者公钥可独立取得，但回执只携带指纹；验证必须依赖外部信任。
    assert data["recipient_key_id"] == signer.key_id
    public_key = load_public_key(signer.public_key_pem.encode("ascii"))
    assert public_key is not None
