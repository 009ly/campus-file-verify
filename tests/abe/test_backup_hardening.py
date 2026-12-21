"""P0-05：备份清单、原子恢复、旧备份兼容与恢复回滚测试。"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from pathlib import Path

import pytest

from campus_file_verify.abe import authority as authority_module
from campus_file_verify.abe.authority import AbeAuthority
from campus_file_verify.abe.errors import ABEAuthorityError, ABEFileError
from campus_file_verify.abe.service import AbeService
from campus_file_verify.abe.store import ABE_DB_VERSION, AbeStore
from campus_file_verify.config import AppPaths
from campus_file_verify.crypto import (
    generate_key_pair,
    public_key_fingerprint,
    public_key_to_pem,
)


def _authority(paths: AppPaths):
    store = AbeStore(paths.abe_db_path)
    store.initialize()
    return store, AbeAuthority(paths, store)


def _initialized_authority(tmp_path: Path, rng_factory, *, name: str = "data"):
    paths = AppPaths(tmp_path / name)
    store, authority = _authority(paths)
    authority.initialize("管理员口令", rng=rng_factory(900))
    return paths, store, authority


def test_backup_manifest_contains_hashes_and_restore_preserves_aa_signing_identity(
    tmp_path: Path, rng_factory
) -> None:
    paths, _store, authority = _initialized_authority(tmp_path, rng_factory)
    source_context = authority.load_public_context()
    backup_dir = tmp_path / "backup"
    result = authority.backup_to(backup_dir)
    assert result.audit_saved

    manifest_path = backup_dir / "backup-manifest.json"
    assert manifest_path.is_file()
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["format"] == "cfv-abe-backup"
    names = {item["path"] for item in manifest["files"]}
    assert {"abe.sqlite", "schema.json", "pk.json", "msk.enc"} <= names
    assert {"aa-signing.pem", "aa-signing.pub.pem", "aa-signing.vault.json"} <= names
    for item in manifest["files"]:
        path = backup_dir / item["path"]
        assert path.stat().st_size == item["size"]
        assert hashlib.sha256(path.read_bytes()).hexdigest() == item["sha256"]

    restored_paths = AppPaths(tmp_path / "restored")
    _restored_store, restored = _authority(restored_paths)
    restore = restored.restore_from(backup_dir, admin_password="管理员口令")
    assert restore.context.params_id == source_context.params_id
    assert restore.context.signer_key_id == source_context.signer_key_id
    assert restore.msk_verified is True
    assert not (restored_paths.abe_data_dir / "backup-manifest.json").exists()
    assert restored_paths.abe_aa_signing_private_key_path.is_file()
    assert restored.load_public_context().signer_key_id == source_context.signer_key_id


def test_backup_source_unknown_file_is_rejected_without_creating_destination(
    tmp_path: Path, rng_factory
) -> None:
    paths, _store, authority = _initialized_authority(tmp_path, rng_factory)
    (paths.abe_data_dir / "unknown.bin").write_bytes(b"unexpected")
    destination = tmp_path / "backup"
    with pytest.raises(ABEAuthorityError):
        authority.backup_to(destination)
    assert not destination.exists()


def test_backup_copy_interruption_cleans_staging_without_destination(
    tmp_path: Path, rng_factory, monkeypatch
) -> None:
    _paths, _store, authority = _initialized_authority(tmp_path, rng_factory)

    def fail_copy(selection, staging):
        (Path(staging) / "partial.bin").write_bytes(b"partial")
        raise OSError("模拟备份复制中断")

    monkeypatch.setattr(
        authority_module,
        "copy_validation_to_directory",
        fail_copy,
    )
    destination = tmp_path / "backup"
    with pytest.raises(ABEAuthorityError):
        authority.backup_to(destination)
    assert not destination.exists()
    assert not list(tmp_path.glob(".backup.cfv-backup-*"))


def test_restore_with_wrong_admin_password_is_rejected_before_switch(
    tmp_path: Path, rng_factory
) -> None:
    _paths, _store, authority = _initialized_authority(tmp_path, rng_factory)
    backup_dir = tmp_path / "backup"
    authority.backup_to(backup_dir)
    target_paths = AppPaths(tmp_path / "restored")
    target_store, target_authority = _authority(target_paths)
    original = target_paths.abe_db_path.read_bytes()
    with pytest.raises(ABEAuthorityError, match="主私钥"):
        target_authority.restore_from(backup_dir, admin_password="错误口令")
    assert target_paths.abe_db_path.read_bytes() == original
    assert target_store.get_system() is None


def test_restore_rejects_tampered_backup_and_leaves_target_unchanged(
    tmp_path: Path, rng_factory
) -> None:
    _paths, _store, authority = _initialized_authority(tmp_path, rng_factory)
    backup_dir = tmp_path / "backup"
    authority.backup_to(backup_dir)
    db_path = backup_dir / "abe.sqlite"
    db_path.write_bytes(db_path.read_bytes() + b"tampered")

    target_paths = AppPaths(tmp_path / "restored")
    target_store, target_authority = _authority(target_paths)
    original = target_paths.abe_db_path.read_bytes()
    with pytest.raises(ABEAuthorityError, match="备份预检失败"):
        target_authority.restore_from(backup_dir)
    assert target_paths.abe_db_path.read_bytes() == original
    assert target_store.get_system() is None


def test_restore_rolls_back_if_post_swap_context_load_fails(
    tmp_path: Path, rng_factory, monkeypatch
) -> None:
    _paths, _store, authority = _initialized_authority(tmp_path, rng_factory)
    backup_dir = tmp_path / "backup"
    authority.backup_to(backup_dir)

    target_paths = AppPaths(tmp_path / "restored")
    _target_store, target_authority = _authority(target_paths)
    original_bytes = target_paths.abe_db_path.read_bytes()
    original_entries = sorted(item.name for item in target_paths.abe_data_dir.iterdir())

    def fail_load():
        raise ABEAuthorityError("模拟恢复后参数加载失败")

    monkeypatch.setattr(target_authority, "load_public_context", fail_load)
    with pytest.raises(ABEAuthorityError, match="模拟恢复后参数加载失败"):
        target_authority.restore_from(backup_dir)
    assert target_paths.abe_db_path.read_bytes() == original_bytes
    assert sorted(item.name for item in target_paths.abe_data_dir.iterdir()) == original_entries


def test_old_backup_without_manifest_or_aa_signing_files_can_restore(
    tmp_path: Path, rng_factory
) -> None:
    _paths, _store, authority = _initialized_authority(tmp_path, rng_factory)
    backup_dir = tmp_path / "backup"
    authority.backup_to(backup_dir)
    (backup_dir / "backup-manifest.json").unlink()
    for name in ("aa-signing.pem", "aa-signing.pub.pem", "aa-signing.vault.json"):
        (backup_dir / name).unlink()

    target_paths = AppPaths(tmp_path / "restored")
    _store, restored = _authority(target_paths)
    result = restored.restore_from(backup_dir)
    assert result.context.params_id == authority.system_record().params_id
    assert result.context.signer_key_id == ""


def test_known_backup_directory_is_rejected_as_distribution_directory(
    tmp_path: Path, rng_factory
) -> None:
    paths, store, authority = _initialized_authority(tmp_path, rng_factory)
    backup_dir = tmp_path / "backup"
    authority.backup_to(backup_dir)
    svc = AbeService(paths, store, authority)
    with pytest.raises(ABEFileError):
        svc.set_distribution_directory(backup_dir)
    nested = backup_dir / "nested"
    nested.mkdir()
    with pytest.raises(ABEFileError):
        svc.set_distribution_directory(nested)


def test_store_initializes_v1_database_to_current_schema(tmp_path: Path) -> None:
    paths = AppPaths(tmp_path / "data")
    paths.abe_data_dir.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(paths.abe_db_path)
    try:
        connection.executescript(
            """
            CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            INSERT INTO settings(key, value) VALUES ('existing', 'kept');
            PRAGMA user_version = 1;
            """
        )
        connection.commit()
    finally:
        connection.close()

    store = AbeStore(paths.abe_db_path)
    store.initialize()
    connection = sqlite3.connect(paths.abe_db_path)
    try:
        assert connection.execute("PRAGMA user_version").fetchone()[0] == ABE_DB_VERSION
        tables = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type IN ('table','index')"
            )
        }
        assert {
            "trusted_signers",
            "distribution_history",
            "package_receipts",
        } <= tables
    finally:
        connection.close()
    assert store.get_setting("existing") == "kept"


def test_store_migrates_v2_trust_roles_and_history_metadata(
    tmp_path: Path,
) -> None:
    paths = AppPaths(tmp_path / "data")
    paths.abe_data_dir.mkdir(parents=True, exist_ok=True)
    legacy_private = generate_key_pair()
    legacy_public = legacy_private.public_key()
    legacy_key_id = public_key_fingerprint(legacy_public)
    legacy_pem = public_key_to_pem(legacy_public).decode("ascii")
    connection = sqlite3.connect(paths.abe_db_path)
    try:
        connection.executescript(
            """
            CREATE TABLE trusted_signers (
                key_id          TEXT NOT NULL,
                role            TEXT NOT NULL CHECK (role IN ('aa', 'sender')),
                label           TEXT NOT NULL DEFAULT '',
                public_key_pem  TEXT NOT NULL,
                added_at        TEXT NOT NULL,
                status          TEXT NOT NULL CHECK (status IN ('trusted', 'revoked')),
                PRIMARY KEY (key_id, role)
            );
            CREATE TABLE distribution_history (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                occurred_at     TEXT NOT NULL,
                direction       TEXT NOT NULL CHECK (direction IN ('send', 'receive')),
                package_id      TEXT NOT NULL,
                state           TEXT NOT NULL,
                registration_id INTEGER,
                error_category  TEXT NOT NULL DEFAULT ''
            );
            PRAGMA user_version = 2;
            """
        )
        connection.execute(
            "INSERT INTO trusted_signers "
            "(key_id, role, label, public_key_pem, added_at, status) "
            "VALUES (?, 'sender', '旧信任', ?, '2026-12-20 10:00:00', 'trusted')",
            (legacy_key_id, legacy_pem),
        )
        connection.execute(
            "INSERT INTO distribution_history "
            "(occurred_at, direction, package_id, state, registration_id, "
            "error_category) VALUES (?, 'send', ?, 'published', 1, '')",
            ("2026-12-20 10:01:00", "a" * 32),
        )
        connection.commit()
    finally:
        connection.close()

    store = AbeStore(paths.abe_db_path)
    store.initialize()
    connection = sqlite3.connect(paths.abe_db_path)
    try:
        assert connection.execute("PRAGMA user_version").fetchone()[0] == ABE_DB_VERSION
        columns = {
            row[1]
            for row in connection.execute("PRAGMA table_info(distribution_history)")
        }
        assert {"sender_key_id", "file_sha256"} <= columns
        temp_tables = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' "
                "AND name LIKE 'trusted_signers_v2_old'"
            )
        }
        assert temp_tables == set()
    finally:
        connection.close()

    old = store.get_trusted_signer(legacy_key_id, role="sender")
    assert old is not None and old.label == "旧信任"
    history = store.find_latest_outbound_history("a" * 32)
    assert history is not None
    assert history.sender_key_id == ""
    assert history.file_sha256 == ""

    recipient_private = generate_key_pair()
    recipient_public = recipient_private.public_key()
    recipient = store.add_trusted_signer(
        key_id=public_key_fingerprint(recipient_public),
        role="recipient",
        label="接收者",
        public_key_pem=public_key_to_pem(recipient_public).decode("ascii"),
    )
    assert recipient.role == "recipient"
