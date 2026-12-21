"""阶段 5：公钥/msk/接收者密钥文件、AA 与本地 ABE 存储测试。"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from campus_file_verify.abe import keyfiles, kpabe
from campus_file_verify.abe.adaptation import (
    RecipientKey,
    build_recipient_policy,
)
from campus_file_verify.abe.authority import (
    AbeAuthority,
    recipient_attributes_digest,
)
from campus_file_verify.abe.errors import (
    ABEAuthorityError,
    ABEKeyFileError,
    ABEValidationError,
)
from campus_file_verify.abe.schema import ANY_VALUE, Attribute, AttributeSchema
from campus_file_verify.abe.store import ABE_DB_VERSION, AbeStore
from campus_file_verify.config import AppPaths

A_ATTRIBUTES = {
    "学校": "JNU",
    "学院": "计算机学院",
    "培养阶段": "研究生",
    "专业": "密码学",
}
B_ATTRIBUTES = {
    "学校": "JNU",
    "学院": "计算机学院",
    "培养阶段": "研究生",
    "专业": "软件工程",
}
C_ATTRIBUTES = {
    "学校": "JNU",
    "学院": "计算机学院",
    "培养阶段": "本科",
    "专业": "密码学",
}


def _paths(tmp_path: Path, **kwargs) -> AppPaths:
    return AppPaths(tmp_path / "data", **kwargs)


def _authority(paths: AppPaths) -> AbeAuthority:
    return AbeAuthority(paths, AbeStore(paths.abe_db_path))


def _recipient_key(rng_factory):
    schema = AttributeSchema.default()
    pk, msk = kpabe.setup(rng=rng_factory(500))
    policy = build_recipient_policy(schema, A_ATTRIBUTES)
    secret_key = kpabe.keygen(pk, msk, policy.policy, rng=rng_factory(501))
    return RecipientKey(
        key_id="key-1",
        recipient_id="A",
        params_id=kpabe.public_key_fingerprint(pk),
        recipient_policy=policy,
        secret_key=secret_key,
    )


def test_public_key_file_roundtrip_and_tamper(tmp_path, rng_factory) -> None:
    pk, _msk = kpabe.setup(rng=rng_factory(510))
    path = tmp_path / "pk.json"
    keyfiles.save_public_key(path, pk)
    loaded = keyfiles.load_public_key(path)
    assert kpabe.public_key_fingerprint(loaded) == kpabe.public_key_fingerprint(pk)
    assert loaded == pk

    data = json.loads(path.read_text(encoding="utf-8"))
    data["g2_b1"] = "00" * 64
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ABEKeyFileError):
        keyfiles.load_public_key(path)
    with pytest.raises(FileExistsError):
        keyfiles.save_public_key(path, pk)


def test_master_secret_key_file_roundtrip_wrong_password_and_tamper(
    tmp_path, rng_factory
) -> None:
    pk, msk = kpabe.setup(rng=rng_factory(511))
    params_id = kpabe.public_key_fingerprint(pk)
    path = tmp_path / "msk.enc"
    keyfiles.save_master_secret_key(
        path,
        msk,
        "管理员口令-123",
        params_id=params_id,
    )
    loaded = keyfiles.load_master_secret_key(path, "管理员口令-123")
    assert loaded.params_id == params_id
    assert loaded.schema_version is None
    assert loaded.master_secret_key == msk

    raw = path.read_bytes()
    assert b'"alpha"' not in raw
    assert "管理员口令-123".encode("utf-8") not in raw
    with pytest.raises(ABEKeyFileError):
        keyfiles.load_master_secret_key(path, "wrong-password")

    document = json.loads(raw.decode("utf-8"))
    ciphertext = document["ciphertext"]
    document["ciphertext"] = ("A" if ciphertext[0] != "A" else "B") + ciphertext[1:]
    tampered = tmp_path / "msk-tampered.enc"
    tampered.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(ABEKeyFileError):
        keyfiles.load_master_secret_key(tampered, "管理员口令-123")

    raw2 = bytearray(path.read_bytes())
    raw2[-2] = ord("X") if raw2[-2] != ord("X") else ord("Y")
    broken = tmp_path / "msk-broken.enc"
    broken.write_bytes(bytes(raw2))
    with pytest.raises(ABEKeyFileError):
        keyfiles.load_master_secret_key(broken, "管理员口令-123")


def test_recipient_key_file_roundtrip_and_wrong_password(tmp_path, rng_factory) -> None:
    recipient = _recipient_key(rng_factory)
    path = tmp_path / "recipient.cfvakey"
    keyfiles.save_recipient_key(path, recipient, "接收者口令")
    loaded = keyfiles.load_recipient_key(path, "接收者口令")
    assert loaded.key_id == recipient.key_id
    assert loaded.recipient_id == recipient.recipient_id
    assert loaded.params_id == recipient.params_id
    assert loaded.recipient_policy == recipient.recipient_policy
    assert loaded.secret_key.sk1 == recipient.secret_key.sk1
    assert loaded.secret_key.sk2 == recipient.secret_key.sk2
    assert loaded.secret_key.sk3 == recipient.secret_key.sk3
    assert loaded.secret_key.sk4 == recipient.secret_key.sk4
    raw = path.read_bytes()
    for attribute_value in A_ATTRIBUTES.values():
        assert attribute_value.encode("utf-8") not in raw
    with pytest.raises(ABEKeyFileError):
        keyfiles.load_recipient_key(path, "wrong")
    with pytest.raises(ABEKeyFileError):
        keyfiles.load_master_secret_key(path, "接收者口令")


def test_recipient_key_file_rejects_header_and_payload_mismatch(
    tmp_path, rng_factory
) -> None:
    recipient = _recipient_key(rng_factory)
    path = tmp_path / "recipient.cfvakey"
    keyfiles.save_recipient_key(path, recipient, "password")
    document = json.loads(path.read_text(encoding="utf-8"))
    document["schema_version"] = 2
    tampered = tmp_path / "header-tampered.cfvakey"
    tampered.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(ABEKeyFileError):
        keyfiles.load_recipient_key(tampered, "password")


def test_authority_initialize_and_persist(tmp_path, rng_factory) -> None:
    paths = _paths(tmp_path)
    authority = _authority(paths)
    assert authority.system_record() is None
    assert not paths.abe_schema_path.exists()

    result = authority.initialize(
        "管理员口令",
        rng=rng_factory(520),
    )
    assert paths.abe_schema_path.is_file()
    assert paths.abe_pk_path.is_file()
    assert paths.abe_msk_path.is_file()
    assert result.context.params_id == kpabe.public_key_fingerprint(
        result.context.public_key
    )
    assert result.context.schema_version == 1
    assert result.context.schema.dimension_names == (
        "学校",
        "学院",
        "培养阶段",
        "专业",
    )
    assert result.audit_saved

    # 重新构造应用对象后仍可加载同一系统和主私钥。
    reopened = _authority(paths)
    context = reopened.load_public_context()
    assert context.params_id == result.context.params_id
    assert context.schema == result.context.schema
    assert context.public_key == result.context.public_key
    loaded_msk = reopened.unlock_master_secret("管理员口令")
    assert loaded_msk.params_id == result.context.params_id
    assert loaded_msk.schema_version is None

    with pytest.raises(ABEAuthorityError):
        reopened.initialize("管理员口令", rng=rng_factory(521))
    with pytest.raises(ABEKeyFileError):
        reopened.unlock_master_secret("wrong")


def test_authority_initialize_refuses_to_overwrite_partial_files(
    tmp_path, rng_factory
) -> None:
    paths = _paths(tmp_path)
    paths.abe_data_dir.mkdir(parents=True, exist_ok=True)
    paths.abe_schema_path.write_text("{}", encoding="utf-8")
    authority = _authority(paths)
    with pytest.raises(ABEAuthorityError):
        authority.initialize("password", rng=rng_factory(522))


def test_authority_issues_independent_keys_and_records_no_secret_values(
    tmp_path, rng_factory
) -> None:
    paths = _paths(tmp_path)
    authority = _authority(paths)
    authority.initialize("管理员口令", rng=rng_factory(530))
    first = authority.issue_recipient_key(
        "A",
        A_ATTRIBUTES,
        "管理员口令",
        "A-口令",
        rng=rng_factory(531),
    )
    second = authority.issue_recipient_key(
        "B",
        B_ATTRIBUTES,
        "管理员口令",
        "B-口令",
        rng=rng_factory(532),
    )
    third = authority.issue_recipient_key(
        "C",
        C_ATTRIBUTES,
        "管理员口令",
        "C-口令",
        rng=rng_factory(533),
    )
    assert len({first.key_id, second.key_id, third.key_id}) == 3
    assert all(item.key_file_path.is_file() for item in (first, second, third))
    assert all(
        not item.key_file_path.name.endswith(".cfvabe")
        for item in (first, second, third)
    )
    assert {item.key_file_path.parent for item in (first, second, third)} == {
        paths.abe_keys_dir
    }
    assert all(item.audit_saved for item in (first, second, third))

    key_a = keyfiles.load_recipient_key(first.key_file_path, "A-口令")
    key_b = keyfiles.load_recipient_key(second.key_file_path, "B-口令")
    assert key_a.recipient_id == "A"
    assert key_b.recipient_id == "B"
    assert key_a.recipient_policy.own_attributes != key_b.recipient_policy.own_attributes
    assert key_a.secret_key != key_b.secret_key

    records = authority.list_issued_keys()
    assert len(records) == 3
    assert {record.recipient_id for record in records} == {"A", "B", "C"}
    assert all(len(record.attributes_digest) == 64 for record in records)
    assert len({record.attributes_digest for record in records}) == 3
    assert authority.list_issued_keys("A")[0].key_id == first.key_id

    events = authority.store.list_audit_events()
    assert any(event.event_type == "system_init" for event in events)
    assert sum(event.event_type == "key_issue" for event in events) == 3
    assert all(event.result_category == "success" for event in events)

    # 本地数据库和密钥文件都不应出现属性值或主私钥字段。
    database_bytes = paths.abe_db_path.read_bytes()
    for attribute_value in (*A_ATTRIBUTES.values(), *B_ATTRIBUTES.values()):
        assert attribute_value.encode("utf-8") not in database_bytes
    for key_file in (first.key_file_path, second.key_file_path, third.key_file_path):
        key_bytes = key_file.read_bytes()
        document = json.loads(key_bytes.decode("utf-8"))
        # 密文是随机 Base64，可能偶然出现 ASCII 属性值子串；只检查明文容器字段。
        public_document = {
            key: value for key, value in document.items() if key != "ciphertext"
        }
        public_text = json.dumps(public_document, ensure_ascii=False, sort_keys=True)
        for attribute_value in (*A_ATTRIBUTES.values(), *B_ATTRIBUTES.values()):
            assert attribute_value not in public_text
        assert '"alpha"' not in public_text
    msk_text = paths.abe_msk_path.read_text(encoding="utf-8")
    assert '"alpha"' not in msk_text
    assert "管理员口令" not in msk_text


def test_authority_wrong_admin_password_and_recipient_validation(
    tmp_path, rng_factory
) -> None:
    paths = _paths(tmp_path)
    authority = _authority(paths)
    authority.initialize("管理员口令", rng=rng_factory(540))
    with pytest.raises(ABEValidationError):
        authority.issue_recipient_key(
            "A",
            A_ATTRIBUTES,
            "wrong",
            "export",
            rng=rng_factory(541),
        )
    with pytest.raises(ABEValidationError):
        authority.issue_recipient_key(
            "A",
            {"学院": "不存在学院"},
            "管理员口令",
            "export",
            rng=rng_factory(542),
        )
    with pytest.raises(ABEAuthorityError):
        authority.issue_recipient_key(
            "",
            A_ATTRIBUTES,
            "管理员口令",
            "export",
            rng=rng_factory(543),
        )
    assert authority.list_issued_keys() == ()


def test_authority_refuses_to_export_key_into_distribution_directory(
    tmp_path, rng_factory
) -> None:
    shared = tmp_path / "shared"
    shared.mkdir()
    paths = AppPaths(tmp_path / "data", distribution_dir=shared)
    authority = _authority(paths)
    authority.initialize("管理员口令", rng=rng_factory(550))
    with pytest.raises(ABEAuthorityError):
        authority.issue_recipient_key(
            "A",
            A_ATTRIBUTES,
            "管理员口令",
            "export",
            output_path=shared / "A.cfvakey",
            rng=rng_factory(551),
        )
    assert list(shared.iterdir()) == []
    assert authority.list_issued_keys() == ()


def test_authority_reissue_keeps_old_keys_and_files(tmp_path, rng_factory) -> None:
    paths = _paths(tmp_path)
    authority = _authority(paths)
    authority.initialize("管理员口令", rng=rng_factory(560))
    first = authority.issue_recipient_key(
        "A",
        A_ATTRIBUTES,
        "管理员口令",
        "old-export",
        rng=rng_factory(561),
    )
    second = authority.issue_recipient_key(
        "A",
        {**A_ATTRIBUTES, "学院": "网络空间安全学院"},
        "管理员口令",
        "new-export",
        rng=rng_factory(562),
    )
    assert first.key_id != second.key_id
    assert first.key_file_path.is_file()
    assert second.key_file_path.is_file()
    old_key = keyfiles.load_recipient_key(first.key_file_path, "old-export")
    new_key = keyfiles.load_recipient_key(second.key_file_path, "new-export")
    assert old_key.recipient_policy.own_attributes != new_key.recipient_policy.own_attributes
    assert len(authority.list_issued_keys()) == 2


def test_store_audit_contract_and_user_version(tmp_path) -> None:
    paths = _paths(tmp_path)
    store = AbeStore(paths.abe_db_path)
    store.initialize()
    connection = sqlite3.connect(paths.abe_db_path)
    try:
        assert connection.execute("PRAGMA user_version").fetchone()[0] == ABE_DB_VERSION
    finally:
        connection.close()

    store.record_audit("system_init", "success")
    store.record_audit("decrypt", "failure", error_category="integrity")
    events = store.list_audit_events()
    assert [event.result_category for event in events] == ["failure", "success"]
    with pytest.raises(Exception):
        store.record_audit("key_issue", "success", error_category="integrity")
    with pytest.raises(Exception):
        store.record_audit("unknown", "success")
    with pytest.raises(Exception):
        store.record_audit("publish", "unknown")
    with pytest.raises(Exception):
        store.record_audit("publish", "success", package_id="not-a-package-id")


def test_backup_and_restore_into_fresh_data_dir(tmp_path, rng_factory) -> None:
    paths = _paths(tmp_path)
    authority = _authority(paths)
    authority.initialize("管理员口令", rng=rng_factory(570))
    issued = authority.issue_recipient_key(
        "A",
        A_ATTRIBUTES,
        "管理员口令",
        "A-口令",
        rng=rng_factory(571),
    )
    backup_dir = tmp_path / "backup"
    backup = authority.backup_to(backup_dir)
    assert backup.backup_dir == backup_dir
    assert (backup_dir / "msk.enc").is_file()
    assert (backup_dir / "abe.sqlite").is_file()
    assert (backup_dir / "keys" / issued.key_file_path.name).is_file()
    assert backup.audit_saved

    restored_paths = AppPaths(tmp_path / "restored-data")
    restored = _authority(restored_paths)
    restore = restored.restore_from(backup_dir)
    assert restore.context.params_id == authority.system_record().params_id
    assert restore.context.schema.version == 1
    loaded_msk = restored.unlock_master_secret("管理员口令")
    assert loaded_msk.params_id == restore.context.params_id
    restored_key = keyfiles.load_recipient_key(
        restored_paths.abe_keys_dir / issued.key_file_path.name,
        "A-口令",
    )
    assert restored_key.recipient_id == "A"
    assert len(restored.list_issued_keys()) == 1
    assert restore.audit_saved

    with pytest.raises(ABEAuthorityError):
        restored.restore_from(backup_dir)


def test_backup_rejects_overlap_and_nonempty_destination(tmp_path, rng_factory) -> None:
    paths = _paths(tmp_path)
    authority = _authority(paths)
    authority.initialize("管理员口令", rng=rng_factory(580))
    with pytest.raises(ABEAuthorityError):
        authority.backup_to(paths.abe_data_dir / "backup")
    nonempty = tmp_path / "nonempty"
    nonempty.mkdir()
    (nonempty / "x.txt").write_text("x", encoding="utf-8")
    with pytest.raises(ABEAuthorityError):
        authority.backup_to(nonempty)


def test_restore_rejects_incomplete_backup(tmp_path, rng_factory) -> None:
    paths = _paths(tmp_path)
    authority = _authority(paths)
    authority.initialize("管理员口令", rng=rng_factory(590))
    backup = authority.backup_to(tmp_path / "backup")
    (backup.backup_dir / "msk.enc").unlink()
    restored = _authority(AppPaths(tmp_path / "restored-data"))
    with pytest.raises(ABEAuthorityError):
        restored.restore_from(backup.backup_dir)


def test_schema_callback_for_recipient_attributes_digest_is_stable() -> None:
    schema = AttributeSchema.default()
    attrs = schema.validate_own_attributes(A_ATTRIBUTES)
    digest = recipient_attributes_digest(attrs, schema)
    assert len(digest) == 64
    assert digest == recipient_attributes_digest(attrs, schema)
    assert digest != recipient_attributes_digest(
        schema.validate_own_attributes(B_ATTRIBUTES), schema
    )
