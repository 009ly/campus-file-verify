"""签名私钥加密保护、状态诊断、旧版迁移与显式轮换测试。"""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from campus_file_verify.bootstrap import build_application
from campus_file_verify.config import AppPaths
from campus_file_verify.crypto import (
    load_private_key,
    private_key_to_pem,
)
from campus_file_verify.errors import KeyUnavailableError, SigningError
from campus_file_verify.keys import SigningKeyState


def _paths(tmp_path: Path) -> AppPaths:
    return AppPaths(tmp_path / "data")


def test_new_signing_private_key_is_encrypted_and_vault_protected(tmp_path: Path) -> None:
    app = build_application(_paths(tmp_path))
    active = app.active_key
    private_path = app.key_manager.private_key_path(active.key_id)
    vault_path = app.key_manager.vault_path(active.key_id)

    assert private_path.is_file()
    assert vault_path.is_file()
    raw = private_path.read_bytes()
    assert raw.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----")
    with pytest.raises((TypeError, ValueError)):
        load_private_key(raw)
    assert app.key_manager.signing_key_state() == SigningKeyState.READY


def test_missing_private_key_does_not_rotate_and_verification_still_works(
    tmp_path: Path,
    sample_file: Path,
) -> None:
    paths = _paths(tmp_path)
    app = build_application(paths)
    record = app.registration_service.register_file(sample_file)
    active_id = app.active_key.key_id
    app.key_manager.private_key_path(active_id).unlink()

    restarted = build_application(paths)
    assert restarted.active_key.key_id == active_id
    assert restarted.key_manager.signing_key_state() == SigningKeyState.MISSING
    assert len(restarted.database.list_key_records()) == 1

    with pytest.raises(SigningError):
        restarted.registration_service.register_file(sample_file)
    outcome = restarted.verification_service.verify(record.id)
    assert outcome.content_result == "一致"
    assert outcome.signature_result == "通过"


def test_missing_vault_is_distinguished_and_rotation_is_explicit(
    tmp_path: Path,
    sample_file: Path,
) -> None:
    app = build_application(_paths(tmp_path))
    old = app.active_key
    old_record = app.registration_service.register_file(sample_file)
    old_private = app.key_manager.private_key_path(old.key_id)
    old_vault = app.key_manager.vault_path(old.key_id)
    old_vault.unlink()

    assert app.key_manager.signing_key_state() == SigningKeyState.VAULT_UNAVAILABLE
    with pytest.raises(SigningError):
        app.registration_service.register_file(sample_file)
    assert len([r for r in app.database.list_key_records() if r.status == "retired"]) == 0
    with pytest.raises(KeyUnavailableError):
        app.key_manager.unlock()
    assert app.key_manager.signing_key_state() == SigningKeyState.LOCKED

    new = app.key_manager.rotate_signing_key()
    assert new.key_id != old.key_id
    assert old_private.is_file()
    assert not old_vault.exists()
    assert app.key_manager.signing_key_state() == SigningKeyState.READY
    records = {record.key_id: record for record in app.database.list_key_records()}
    assert records[old.key_id].status == "retired"
    assert records[new.key_id].status == "active"
    # 轮换不是静默删除：旧公钥仍能验证旧登记。
    verified = app.verification_service.verify(old_record.id)
    assert verified.content_result == "一致"
    assert verified.signature_result == "通过"


def test_lock_and_unlock_are_explicit(tmp_path: Path, sample_file: Path) -> None:
    app = build_application(_paths(tmp_path))
    app.key_manager.lock()
    assert app.key_manager.signing_key_state() == SigningKeyState.LOCKED
    with pytest.raises(SigningError):
        app.registration_service.register_file(sample_file)
    app.key_manager.unlock()
    assert app.key_manager.signing_key_state() == SigningKeyState.READY
    record = app.registration_service.register_file(sample_file)
    assert record.id > 0


def test_legacy_private_key_requires_explicit_migration(
    tmp_path: Path,
    sample_file: Path,
) -> None:
    app = build_application(_paths(tmp_path))
    active = app.active_key
    _record, private_key = app.key_manager.get_signing_key()
    private_path = app.key_manager.private_key_path(active.key_id)
    vault_path = app.key_manager.vault_path(active.key_id)
    private_key_plaintext = private_key_to_pem(private_key)
    private_path.write_bytes(private_key_plaintext)
    vault_path.unlink()

    assert app.key_manager.signing_key_state() == SigningKeyState.LEGACY_UNENCRYPTED
    with pytest.raises(SigningError):
        app.registration_service.register_file(sample_file)

    migrated = app.key_manager.migrate_legacy_signing_key()
    assert migrated.key_id == active.key_id
    assert app.key_manager.signing_key_state() == SigningKeyState.READY
    assert private_path.read_bytes().startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----")
    backup_path = app.key_manager.legacy_backup_path(active.key_id)
    assert backup_path.is_file()
    # 备份应是 OS 保管库密封的 JSON，不能是可直接加载的明文私钥。
    backup_bytes = backup_path.read_bytes()
    assert backup_bytes.startswith(b"{")
    assert b"-----BEGIN PRIVATE KEY-----" not in backup_bytes
    record = app.registration_service.register_file(sample_file)
    assert record.id > 0


def test_signing_identity_survives_local_data_backup_copy(
    tmp_path: Path,
    sample_file: Path,
) -> None:
    paths = _paths(tmp_path)
    app = build_application(paths)
    record = app.registration_service.register_file(sample_file)
    backup_paths = AppPaths(tmp_path / "restored-data")
    shutil.copytree(paths.data_dir, backup_paths.data_dir)

    restored = build_application(backup_paths)
    assert restored.active_key.key_id == app.active_key.key_id
    assert restored.key_manager.signing_key_state() == SigningKeyState.READY
    outcome = restored.verification_service.verify(record.id)
    assert outcome.content_result == "一致"
    assert outcome.signature_result == "通过"
    new_record = restored.registration_service.register_file(sample_file)
    assert new_record.key_id == app.active_key.key_id
