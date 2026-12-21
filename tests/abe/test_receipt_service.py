"""FR-23 数字签收回执：生成、信任、导入、重复、篡改和元数据核对。"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from campus_file_verify import receipts
from campus_file_verify.abe import kpabe
from campus_file_verify.abe.adaptation import RecipientKey, build_recipient_policy
from campus_file_verify.abe.authority import AbePublicContext
from campus_file_verify.abe.schema import AttributeSchema, SenderCondition
from campus_file_verify.abe.service import AbeService
from campus_file_verify.abe.store import AbeStore
from campus_file_verify.config import AppPaths
from campus_file_verify.crypto import generate_key_pair
from campus_file_verify.errors import (
    ReceiptPackageError,
    ReceiptSignatureError,
    ReceiptTrustError,
    ReceiptValidationError,
)
from campus_file_verify.signing import RsaSigner

A_ATTRIBUTES = {
    "学校": "JNU",
    "学院": "计算机学院",
    "培养阶段": "研究生",
    "专业": "密码学",
}
CONDITION_GRADUATE = {
    "学校": "JNU",
    "学院": "计算机学院",
    "培养阶段": "研究生",
    "专业": None,
}


class _StubAuthority:
    def __init__(self, context: AbePublicContext) -> None:
        self._context = context

    def load_public_context(self) -> AbePublicContext:
        return self._context


def _recipient_setup(rng_factory):
    schema = AttributeSchema.default()
    public_key, master_secret = kpabe.setup(rng=rng_factory(930))
    policy = build_recipient_policy(schema, A_ATTRIBUTES)
    secret_key = kpabe.keygen(
        public_key,
        master_secret,
        policy.policy,
        rng=rng_factory(931),
    )
    recipient = RecipientKey(
        key_id="recipient-a",
        recipient_id="A",
        params_id=kpabe.public_key_fingerprint(public_key),
        recipient_policy=policy,
        secret_key=secret_key,
    )
    return schema, public_key, recipient


def _setup(tmp_path: Path, rng_factory):
    schema, public_key, recipient = _recipient_setup(rng_factory)
    sender_signer = RsaSigner.from_private_key(generate_key_pair())
    recipient_signer = RsaSigner.from_private_key(generate_key_pair())
    distribution = tmp_path / "dist"
    distribution.mkdir()
    paths = AppPaths(tmp_path / "data", distribution_dir=distribution)
    store = AbeStore(paths.abe_db_path)
    store.initialize()
    store.add_trusted_signer(
        key_id=sender_signer.key_id,
        role="sender",
        label="测试发送者",
        public_key_pem=sender_signer.public_key_pem,
    )
    context = AbePublicContext(
        params_id=kpabe.public_key_fingerprint(public_key),
        schema=schema,
        public_key=public_key,
        system=None,
        trust_state="legacy_unsigned",
    )
    holder: dict[str, RsaSigner | None] = {"signer": sender_signer}
    service = AbeService(
        paths,
        store,
        _StubAuthority(context),
        signer_provider=lambda: holder["signer"],
    )
    return (
        schema,
        recipient,
        sender_signer,
        recipient_signer,
        distribution,
        store,
        service,
        holder,
    )


def _source(tmp_path: Path) -> Path:
    source = tmp_path / "source.txt"
    source.write_bytes(b"receipt source content\n")
    return source


def _signed_package(tmp_path, rng_factory):
    (
        schema,
        recipient,
        sender_signer,
        recipient_signer,
        distribution,
        store,
        service,
        holder,
    ) = _setup(tmp_path, rng_factory)
    source = _source(tmp_path)
    condition = SenderCondition.from_mapping(schema, CONDITION_GRADUATE)
    produced = service.publish(
        source,
        condition,
        distribution_dir=distribution,
    )
    output = tmp_path / "outputs" / "received.txt"
    output.parent.mkdir()
    decrypted = service.decrypt(produced.package_path, recipient, output)
    return (
        schema,
        recipient,
        sender_signer,
        recipient_signer,
        distribution,
        store,
        service,
        holder,
        produced,
        decrypted,
    )


def _trust_recipient(store: AbeStore, signer: RsaSigner) -> None:
    store.add_trusted_signer(
        key_id=signer.key_id,
        role="recipient",
        label="接收者 A",
        public_key_pem=signer.public_key_pem,
    )


def test_receipt_issue_import_duplicate_and_metadata_cross_check(
    tmp_path: Path, rng_factory
) -> None:
    (
        _schema,
        _recipient,
        sender_signer,
        recipient_signer,
        _distribution,
        store,
        service,
        holder,
        produced,
        decrypted,
    ) = _signed_package(tmp_path, rng_factory)
    holder["signer"] = recipient_signer
    _trust_recipient(store, recipient_signer)

    receipt_path = tmp_path / "A.cfvreceipt"
    issued = service.issue_receipt_file(decrypted, receipt_path)
    assert receipt_path.is_file()
    assert issued.audit_saved
    assert issued.receipt.package_id == produced.package_id
    assert issued.receipt.file_sha256 == decrypted.sha256
    assert issued.receipt.sender_key_id == sender_signer.key_id
    assert issued.receipt.recipient_key_id == recipient_signer.key_id
    assert issued.receipt.result == "received"

    parsed = receipts.read_receipt_file(receipt_path)
    assert parsed == issued.receipt
    assert b"public_key_pem" not in receipt_path.read_bytes()

    imported = service.import_receipt(receipt_path)
    assert imported.duplicate is False
    assert imported.package_metadata_checked is True
    assert imported.record.receipt_id == issued.receipt.receipt_id
    assert imported.audit_saved
    assert len(service.list_receipts()) == 1

    duplicate = service.import_receipt(receipt_path)
    assert duplicate.duplicate is True
    assert duplicate.record.receipt_id == imported.record.receipt_id
    assert len(service.list_receipts()) == 1

    event_types = [event.event_type for event in store.list_audit_events(limit=100)]
    assert "receipt_issue" in event_types
    assert "receipt_import" in event_types

    tampered = json.loads(receipt_path.read_text(encoding="utf-8"))
    tampered["file_sha256"] = "0" * 64
    tampered_path = tmp_path / "tampered.cfvreceipt"
    receipts.write_receipt_file(
        tampered_path,
        receipts.parse_receipt(receipts.canonical_json_bytes(tampered)),
    )
    with pytest.raises(ReceiptSignatureError):
        service.import_receipt(tampered_path)

    wrong_digest = receipts.build_receipt(
        package_id=produced.package_id,
        file_sha256="f" * 64,
        sender_key_id=sender_signer.key_id,
        recipient_signer=recipient_signer,
        declared_at="2026-12-21T23:30:00+08:00",
        receipt_id="1" * 32,
    )
    wrong_path = tmp_path / "wrong-digest.cfvreceipt"
    receipts.write_receipt_file(wrong_path, wrong_digest)
    with pytest.raises(ReceiptPackageError):
        service.import_receipt(wrong_path)


def test_receipt_requires_trusted_recipient_and_known_local_package(
    tmp_path: Path, rng_factory
) -> None:
    (
        _schema,
        _recipient,
        sender_signer,
        recipient_signer,
        _distribution,
        store,
        service,
        holder,
        produced,
        decrypted,
    ) = _signed_package(tmp_path, rng_factory)
    holder["signer"] = recipient_signer
    receipt_path = tmp_path / "untrusted.cfvreceipt"
    service.issue_receipt_file(decrypted, receipt_path)

    with pytest.raises(ReceiptTrustError):
        service.import_receipt(receipt_path)

    _trust_recipient(store, recipient_signer)
    store.set_trusted_signer_status(
        recipient_signer.key_id,
        role="recipient",
        status="revoked",
    )
    with pytest.raises(ReceiptTrustError) as revoked:
        service.import_receipt(receipt_path)
    assert revoked.value.category == "receipt_revoked"
    store.set_trusted_signer_status(
        recipient_signer.key_id,
        role="recipient",
        status="trusted",
    )

    unknown_package = receipts.build_receipt(
        package_id="2" * 32,
        file_sha256=decrypted.sha256,
        sender_key_id=sender_signer.key_id,
        recipient_signer=recipient_signer,
        declared_at="2026-12-21T23:31:00+08:00",
        receipt_id="3" * 32,
    )
    unknown_path = tmp_path / "unknown-package.cfvreceipt"
    receipts.write_receipt_file(unknown_path, unknown_package)
    with pytest.raises(ReceiptPackageError):
        service.import_receipt(unknown_path)


def test_receipt_cannot_be_issued_for_unsigned_v1_package(
    tmp_path: Path, rng_factory
) -> None:
    (
        schema,
        recipient,
        _sender_signer,
        recipient_signer,
        distribution,
        _store,
        service,
        holder,
        _produced,
        _decrypted,
    ) = _signed_package(tmp_path, rng_factory)
    holder["signer"] = None
    v1_source = tmp_path / "v1.txt"
    v1_source.write_bytes(b"v1 unsigned content\n")
    v1_produced = service.publish(
        v1_source,
        SenderCondition.from_mapping(schema, CONDITION_GRADUATE),
        distribution_dir=distribution,
    )
    assert v1_produced.envelope_version == 1
    v1_output = tmp_path / "v1-output.txt"
    v1_decrypted = service.decrypt(v1_produced.package_path, recipient, v1_output)
    assert v1_decrypted.signature_status == "unsigned"
    holder["signer"] = recipient_signer
    with pytest.raises(ReceiptValidationError):
        service.issue_receipt_file(v1_decrypted, tmp_path / "v1.cfvreceipt")


def test_receipt_import_with_legacy_outbound_history_marks_unchecked(
    tmp_path: Path, rng_factory
) -> None:
    (
        _schema,
        _recipient,
        sender_signer,
        recipient_signer,
        _distribution,
        store,
        service,
        holder,
        produced,
        decrypted,
    ) = _signed_package(tmp_path, rng_factory)
    holder["signer"] = recipient_signer
    _trust_recipient(store, recipient_signer)
    receipt_path = tmp_path / "legacy-history.cfvreceipt"
    service.issue_receipt_file(decrypted, receipt_path)

    # 模拟 0.3.0 发件历史：包 ID 仍在，但摘要/发送者元数据列为空。
    connection = sqlite3.connect(store.path)
    try:
        connection.execute(
            "UPDATE distribution_history SET sender_key_id = '', file_sha256 = '' "
            "WHERE direction = 'send' AND package_id = ?",
            (produced.package_id,),
        )
        connection.commit()
    finally:
        connection.close()

    imported = service.import_receipt(receipt_path)
    assert imported.duplicate is False
    assert imported.package_metadata_checked is False
    assert imported.receipt.sender_key_id == sender_signer.key_id
