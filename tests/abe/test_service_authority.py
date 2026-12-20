"""阶段 5–6：AA + 高等级 AbeService 的发布、审计、恢复和接收者独立运行测试。"""

from __future__ import annotations

from pathlib import Path

import pytest

from campus_file_verify.abe import keyfiles, service
from campus_file_verify.abe.authority import AbeAuthority
from campus_file_verify.abe.errors import (
    ABEAuthorityError,
    ABEDecryptError,
    ABEError,
)
from campus_file_verify.abe.schema import SenderCondition
from campus_file_verify.abe.service import AbeService
from campus_file_verify.abe.store import AbeStore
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
CONDITION_GRADUATE = {
    "学校": "JNU",
    "学院": "计算机学院",
    "培养阶段": "研究生",
    "专业": None,
}


def _components(paths: AppPaths):
    store = AbeStore(paths.abe_db_path)
    store.initialize()
    authority = AbeAuthority(paths, store)
    return store, authority, AbeService(paths, store, authority)


def _initialize_and_issue(tmp_path: Path, rng_factory):
    distribution = tmp_path / "dist"
    distribution.mkdir()
    paths = AppPaths(tmp_path / "data", distribution_dir=distribution)
    store, authority, service_obj = _components(paths)
    authority.initialize("管理员口令", rng=rng_factory(600))
    key_files = {}
    for index, (name, attrs) in enumerate(
        (("A", A_ATTRIBUTES), ("B", B_ATTRIBUTES), ("C", C_ATTRIBUTES)),
        start=610,
    ):
        result = authority.issue_recipient_key(
            name,
            attrs,
            "管理员口令",
            f"{name}-口令",
            rng=rng_factory(index),
        )
        key_files[name] = result.key_file_path
    return paths, store, authority, service_obj, distribution, key_files


def _source(tmp_path: Path, name: str = "定稿.txt", data: bytes = b"secret content") -> Path:
    path = tmp_path / name
    path.write_bytes(data)
    return path


def test_full_authority_service_flow_and_audit(tmp_path, rng_factory) -> None:
    paths, store, authority, service_obj, distribution, key_files = _initialize_and_issue(
        tmp_path, rng_factory
    )
    assert service_obj.set_distribution_directory(distribution) == distribution
    assert service_obj.get_distribution_directory() == distribution
    source = _source(tmp_path)
    context = service_obj.public_context()
    condition = SenderCondition.from_mapping(context.schema, CONDITION_GRADUATE)
    publish = service_obj.publish(
        source,
        condition,
        package_id=b"\x30" * 16,
        rng=rng_factory(620),
        created_at="2026-12-17 18:00:00",
    )
    assert publish.audit_saved
    assert publish.package_id == "30" * 16
    assert publish.required_attribute_names == ("学校", "学院", "培养阶段")

    listing = service_obj.list_packages()
    assert len(listing.packages) == 1
    assert listing.audit_saved
    assert listing.packages[0].package_id == "30" * 16
    assert "JNU" not in listing.packages[0].required_attribute_names

    keys = {
        name: keyfiles.load_recipient_key(path, f"{name}-口令")
        for name, path in key_files.items()
    }
    out_a = tmp_path / "out" / "A.txt"
    out_a.parent.mkdir()
    decrypted = service_obj.decrypt(publish.package_path, keys["A"], out_a)
    assert out_a.read_bytes() == source.read_bytes()
    assert decrypted.audit_saved
    out_c = tmp_path / "out" / "C.txt"
    with pytest.raises(ABEDecryptError):
        service_obj.decrypt(publish.package_path, keys["C"], out_c)
    assert not out_c.exists()

    events = store.list_audit_events(limit=100)
    event_types = [event.event_type for event in events]
    assert event_types.count("system_init") == 1
    assert event_types.count("key_issue") == 3
    assert event_types.count("publish") == 1
    assert event_types.count("list") == 1
    assert event_types.count("decrypt") == 2
    failures = [event for event in events if event.result_category != "success"]
    assert len(failures) == 1
    assert failures[0].event_type == "decrypt"
    assert failures[0].package_id == "30" * 16
    assert failures[0].error_category in {"integrity", "policy_or_ciphertext"}
    # 审计和数据库不保存属性值或明文。
    database_bytes = paths.abe_db_path.read_bytes()
    for value in (*A_ATTRIBUTES.values(), *B_ATTRIBUTES.values(), *C_ATTRIBUTES.values()):
        assert value.encode("utf-8") not in database_bytes
    assert b"secret content" not in database_bytes


def test_recipient_only_data_dir_can_list_and_decrypt(tmp_path, rng_factory) -> None:
    _paths, _store, _authority, original_service, distribution, key_files = (
        _initialize_and_issue(tmp_path, rng_factory)
    )
    source = _source(tmp_path)
    schema = original_service.public_context().schema
    package = original_service.publish(
        source,
        SenderCondition.from_mapping(schema, CONDITION_GRADUATE),
        package_id=b"\x31" * 16,
        rng=rng_factory(630),
    )

    recipient_paths = AppPaths(
        tmp_path / "recipient-data",
        distribution_dir=distribution,
    )
    recipient_store, _recipient_authority, recipient_service = _components(recipient_paths)
    assert recipient_store.get_system() is None
    recipient_key = keyfiles.load_recipient_key(key_files["A"], "A-口令")
    listing = recipient_service.list_packages()
    assert len(listing.packages) == 1
    out = tmp_path / "received" / "report.txt"
    out.parent.mkdir()
    result = recipient_service.decrypt(package.package_path, recipient_key, out)
    assert out.read_bytes() == source.read_bytes()
    assert result.audit_saved
    assert any(event.event_type == "list" for event in recipient_store.list_audit_events())
    assert any(event.event_type == "decrypt" for event in recipient_store.list_audit_events())


def test_lost_msk_prevents_issuance_but_existing_key_still_decrypts(
    tmp_path, rng_factory
) -> None:
    paths, _store, _authority, service_obj, distribution, key_files = (
        _initialize_and_issue(tmp_path, rng_factory)
    )
    source = _source(tmp_path, data=b"msk loss does not break old keys")
    schema = service_obj.public_context().schema
    package = service_obj.publish(
        source,
        SenderCondition.from_mapping(schema, CONDITION_GRADUATE),
        package_id=b"\x37" * 16,
        rng=rng_factory(690),
    )
    paths.abe_msk_path.unlink()

    restarted_store, restarted_authority, restarted_service = _components(paths)
    with pytest.raises(ABEError):
        restarted_authority.issue_recipient_key(
            "D",
            A_ATTRIBUTES,
            "管理员口令",
            "D-口令",
            rng=rng_factory(691),
        )
    assert restarted_store.list_issued_keys("D") == ()
    recipient_key = keyfiles.load_recipient_key(key_files["A"], "A-口令")
    output = tmp_path / "after-msk-loss" / "received.txt"
    output.parent.mkdir()
    result = restarted_service.decrypt(package.package_path, recipient_key, output)
    assert output.read_bytes() == source.read_bytes()
    assert result.package_id == "37" * 16


def test_restart_reloads_persisted_system_and_decrypts_package(
    tmp_path, rng_factory
) -> None:
    paths, _store, _authority, service_obj, distribution, key_files = (
        _initialize_and_issue(tmp_path, rng_factory)
    )
    source = _source(tmp_path, data=b"survives restart")
    schema = service_obj.public_context().schema
    package = service_obj.publish(
        source,
        SenderCondition.from_mapping(schema, CONDITION_GRADUATE),
        package_id=b"\x36" * 16,
        rng=rng_factory(680),
    )

    # 丢弃内存对象，重新从同一目录装配，模拟进程重启。
    restarted_store, _restarted_authority, restarted_service = _components(paths)
    assert restarted_store.get_system() is not None
    assert restarted_service.public_context().params_id == package.params_id
    recipient_key = keyfiles.load_recipient_key(key_files["A"], "A-口令")
    output = tmp_path / "after-restart" / "received.txt"
    output.parent.mkdir()
    result = restarted_service.decrypt(package.package_path, recipient_key, output)
    assert output.read_bytes() == source.read_bytes()
    assert result.package_id == "36" * 16


def test_backup_restore_then_decrypt_original_package(tmp_path, rng_factory) -> None:
    paths, _store, authority, original_service, distribution, key_files = (
        _initialize_and_issue(tmp_path, rng_factory)
    )
    source = _source(tmp_path, data=b"restore me")
    schema = original_service.public_context().schema
    package = original_service.publish(
        source,
        SenderCondition.from_mapping(schema, CONDITION_GRADUATE),
        package_id=b"\x32" * 16,
        rng=rng_factory(640),
    )
    backup = authority.backup_to(tmp_path / "backup")

    restored_paths = AppPaths(
        tmp_path / "restored-data",
        distribution_dir=distribution,
    )
    restored_store, restored_authority, restored_service = _components(restored_paths)
    restore = restored_authority.restore_from(backup.backup_dir)
    assert restore.context.params_id == package.params_id
    assert restore.audit_saved
    restored_key_path = restored_paths.abe_keys_dir / key_files["A"].name
    restored_key = keyfiles.load_recipient_key(restored_key_path, "A-口令")
    out = tmp_path / "restored-output" / "file.txt"
    out.parent.mkdir()
    result = restored_service.decrypt(package.package_path, restored_key, out)
    assert out.read_bytes() == source.read_bytes()
    assert result.package_id == "32" * 16
    assert restored_store.get_system() is not None
    # 恢复后仍能用同一管理员口令解锁 msk 并签发新密钥。
    issued_after_restore = restored_authority.issue_recipient_key(
        "D",
        A_ATTRIBUTES,
        "管理员口令",
        "D-口令",
        rng=rng_factory(645),
    )
    assert issued_after_restore.key_file_path.is_file()
    assert issued_after_restore.params_id == package.params_id


def test_reissued_key_keeps_old_key_useful(tmp_path, rng_factory) -> None:
    paths = AppPaths(tmp_path / "data", distribution_dir=tmp_path / "dist")
    paths.distribution_dir.mkdir()
    store, authority, service_obj = _components(paths)
    authority.initialize("管理员口令", rng=rng_factory(650))
    old = authority.issue_recipient_key(
        "A",
        A_ATTRIBUTES,
        "管理员口令",
        "old-password",
        rng=rng_factory(651),
    )
    source = _source(tmp_path)
    schema = service_obj.public_context().schema
    package = service_obj.publish(
        source,
        SenderCondition.from_mapping(schema, CONDITION_GRADUATE),
        package_id=b"\x33" * 16,
        rng=rng_factory(652),
    )
    authority.issue_recipient_key(
        "A",
        {**A_ATTRIBUTES, "学院": "网络空间安全学院"},
        "管理员口令",
        "new-password",
        rng=rng_factory(653),
    )
    old_key = keyfiles.load_recipient_key(old.key_file_path, "old-password")
    out = tmp_path / "old-key-output.txt"
    service_obj.decrypt(package.package_path, old_key, out)
    assert out.read_bytes() == source.read_bytes()
    assert len(authority.list_issued_keys("A")) == 2
    assert authority.list_issued_keys("A")[0].key_id != old.key_id


def test_sender_only_data_dir_imports_public_parameters_and_publishes(
    tmp_path, rng_factory
) -> None:
    paths, _store, authority, original_service, distribution, key_files = (
        _initialize_and_issue(tmp_path, rng_factory)
    )
    share = tmp_path / "share"
    share.mkdir()
    pk_out = share / "pk.json"
    schema_out = share / "schema.json"
    authority.export_public_key(pk_out)
    authority.export_schema(schema_out)

    sender_paths = AppPaths(
        tmp_path / "sender-data",
        distribution_dir=distribution,
    )
    sender_store, sender_authority, sender_service = _components(sender_paths)
    with pytest.raises(ABEAuthorityError):
        sender_service.public_context()
    context = sender_authority.import_public_parameters(pk_out, schema_out)
    assert context.system is None
    assert context.is_authority is False
    assert sender_store.get_system() is None
    assert not sender_paths.abe_msk_path.exists()
    with pytest.raises(ABEAuthorityError):
        sender_authority.issue_recipient_key(
            "X",
            A_ATTRIBUTES,
            "管理员口令",
            "X-口令",
            rng=rng_factory(670),
        )
    with pytest.raises(ABEAuthorityError):
        authority.import_public_parameters(pk_out, schema_out, overwrite=True)

    source = _source(tmp_path, data=b"sender-only public context")
    condition = SenderCondition.from_mapping(context.schema, CONDITION_GRADUATE)
    package = sender_service.publish(
        source,
        condition,
        package_id=b"\x35" * 16,
        rng=rng_factory(671),
    )
    recipient_key = keyfiles.load_recipient_key(key_files["A"], "A-口令")
    output = tmp_path / "sender-mode-output.txt"
    original_service.decrypt(package.package_path, recipient_key, output)
    assert output.read_bytes() == source.read_bytes()
    assert any(
        event.event_type == "publish"
        for event in sender_store.list_audit_events()
    )


def test_service_publish_without_system_is_audited(tmp_path, rng_factory) -> None:
    paths = AppPaths(tmp_path / "data", distribution_dir=tmp_path / "dist")
    store, authority, service_obj = _components(paths)
    source = _source(tmp_path)
    from campus_file_verify.abe.schema import AttributeSchema

    condition = SenderCondition.from_mapping(AttributeSchema.default(), CONDITION_GRADUATE)
    with pytest.raises(ABEAuthorityError):
        service_obj.publish(
            source,
            condition,
            distribution_dir=tmp_path / "dist",
            package_id=b"\x34" * 16,
            rng=rng_factory(660),
        )
    events = store.list_audit_events()
    assert events
    assert events[0].event_type == "publish"
    assert events[0].result_category == "parameter_error"
    assert events[0].package_id == "34" * 16


def test_service_set_distribution_directory_rejects_missing_path(tmp_path) -> None:
    paths = AppPaths(tmp_path / "data")
    _store, _authority, service_obj = _components(paths)
    with pytest.raises(Exception):
        service_obj.set_distribution_directory(tmp_path / "missing")
