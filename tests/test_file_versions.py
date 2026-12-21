"""FR-22 文件版本、加密历史快照、验证与恢复测试。"""

from __future__ import annotations

import os
import sqlite3
from pathlib import Path

import pytest

from campus_file_verify.bootstrap import Application, build_application
from campus_file_verify.config import AppPaths
from campus_file_verify.database import Database
from campus_file_verify.errors import (
    DocumentVersionError,
    SnapshotError,
)
from campus_file_verify.services import (
    CONTENT_CHANGED,
    CONTENT_SAME,
    SIGNATURE_PASSED,
)


def _write(path: Path, content: bytes) -> None:
    path.write_bytes(content)


def test_same_path_registrations_become_versions_and_snapshots_restore(
    application: Application,
    tmp_path: Path,
) -> None:
    source = tmp_path / "report.txt"
    _write(source, b"version one\n")
    first = application.registration_service.register_file(source)
    _write(source, b"version two with different content\n")
    second = application.registration_service.register_file(source)

    assert first.id != second.id
    documents = application.document_service.list_documents()
    assert len(documents) == 1
    versions = application.document_service.list_versions(documents[0].id)
    assert [version.version_number for version in versions] == [2, 1]
    assert {version.registration_id for version in versions} == {first.id, second.id}
    assert all(version.origin == "registered" for version in versions)
    assert application.snapshot_store.has_snapshot(first.digest)
    assert application.snapshot_store.has_snapshot(second.digest)

    first_version = min(versions, key=lambda version: version.version_number)
    second_version = max(versions, key=lambda version: version.version_number)
    first_check = application.document_service.verify_version(first_version.id)
    second_check = application.document_service.verify_version(second_version.id)
    assert first_check.ok and first_check.snapshot_verified and first_check.signature_verified
    assert second_check.ok

    restored_path = tmp_path / "restored-v1.txt"
    restored = application.document_service.restore_version(
        first_version.id,
        restored_path,
        now=None,
    )
    assert restored_path.read_bytes() == b"version one\n"
    assert restored.id not in {first.id, second.id}
    restored_version = application.database.get_version_by_registration(restored.id)
    assert restored_version is not None
    assert restored_version.version_number == 3
    assert restored_version.origin == "restored"
    assert restored_version.restored_from_version_id == first_version.id
    assert restored_version.note == "恢复自版本 1"
    assert source.read_bytes() == b"version two with different content\n"

    checks = application.document_service.list_versions(documents[0].id)
    assert len(checks) == 3
    assert application.document_service.verify_version(
        restored_version.id
    ).ok


def test_different_path_can_be_registered_as_new_version_explicitly(
    application: Application,
    tmp_path: Path,
) -> None:
    first_path = tmp_path / "draft.txt"
    second_path = tmp_path / "renamed-draft.txt"
    _write(first_path, b"first draft\n")
    _write(second_path, b"renamed draft content\n")
    first = application.registration_service.register_file(first_path)
    document = application.database.get_version_by_registration(first.id)
    assert document is not None

    second = application.document_service.register_new_version(
        document.document_id,
        second_path,
        note="改名后版本",
    )
    versions = application.document_service.list_versions(document.document_id)
    assert len(versions) == 2
    assert {version.registration_id for version in versions} == {first.id, second.id}
    assert any(version.note == "改名后版本" for version in versions)


def test_restore_refuses_existing_target_and_protected_directories(
    application: Application,
    tmp_path: Path,
) -> None:
    source = tmp_path / "report.txt"
    _write(source, b"restorable\n")
    record = application.registration_service.register_file(source)
    version = application.database.get_version_by_registration(record.id)
    assert version is not None

    existing = tmp_path / "existing.txt"
    existing.write_bytes(b"do not overwrite")
    with pytest.raises(FileExistsError):
        application.document_service.restore_version(
            version.id,
            existing,
        )
    assert existing.read_bytes() == b"do not overwrite"

    protected = application.paths.snapshots_dir / "should-not-write.txt"
    with pytest.raises(DocumentVersionError):
        application.document_service.restore_version(version.id, protected)
    assert not protected.exists()

    protected_tmp = application.paths.tmp_dir / "should-not-write.txt"
    with pytest.raises(DocumentVersionError):
        application.document_service.restore_version(version.id, protected_tmp)
    assert not protected_tmp.exists()


def test_missing_snapshot_reports_unavailable_and_adopts_matching_current_file(
    application: Application,
    tmp_path: Path,
) -> None:
    source = tmp_path / "report.txt"
    _write(source, b"legacy snapshot adoption\n")
    record = application.registration_service.register_file(source)
    version = application.database.get_version_by_registration(record.id)
    assert version is not None
    snapshot_path = application.snapshot_store.snapshot_path(record.digest)
    snapshot_path.unlink()

    check = application.document_service.verify_version(version.id)
    assert not check.snapshot_available
    assert not check.ok
    assert check.signature_verified
    with pytest.raises(SnapshotError):
        application.document_service.restore_version(
            version.id,
            tmp_path / "cannot-restore.txt",
        )

    adopted = application.document_service.adopt_legacy_snapshot(version.id)
    assert adopted.created is True
    check_after = application.document_service.verify_version(version.id)
    assert check_after.ok

    snapshot_path.unlink()
    _write(source, b"current file changed after legacy registration\n")
    with pytest.raises(SnapshotError):
        application.document_service.adopt_legacy_snapshot(version.id)


def test_verify_historical_version_uses_snapshot_not_current_path(
    application: Application,
    tmp_path: Path,
) -> None:
    source = tmp_path / "report.txt"
    _write(source, b"historical content\n")
    record = application.registration_service.register_file(source)
    version = application.database.get_version_by_registration(record.id)
    assert version is not None
    historical_copy = tmp_path / "historical-copy.txt"
    historical_copy.write_bytes(b"historical content\n")
    _write(source, b"new current content\n")

    # 指定历史快照验证不读取当前被改动文件。
    outcome = application.verification_service.verify_path(
        record.id,
        historical_copy,
    )
    assert outcome.content_result == CONTENT_SAME
    assert outcome.signature_result == SIGNATURE_PASSED

    outcome_changed = application.verification_service.verify_path(
        record.id,
        source,
    )
    assert outcome_changed.content_result == CONTENT_CHANGED
    assert outcome_changed.signature_result == "失败"


def test_materialize_version_to_restricted_temp_and_cleanup(
    application: Application,
    tmp_path: Path,
) -> None:
    source = tmp_path / "report.txt"
    _write(source, b"materialized version\n")
    record = application.registration_service.register_file(source)
    version = application.database.get_version_by_registration(record.id)
    assert version is not None
    _write(source, b"changed after registration\n")

    materialized = application.document_service.materialize_version(version.id)
    assert materialized.is_file()
    assert materialized.parent == application.paths.tmp_dir.resolve()
    assert materialized.read_bytes() == b"materialized version\n"
    application.document_service.cleanup_materialized(materialized)
    assert not materialized.exists()
    # 清理入口不得删除受限临时目录外的任意文件。
    outside = tmp_path / "outside.txt"
    outside.write_bytes(b"keep")
    application.document_service.cleanup_materialized(outside)
    assert outside.exists()


def test_v1_registration_database_migrates_into_grouped_versions(tmp_path: Path) -> None:
    paths = AppPaths(tmp_path / "data")
    paths.db_path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(paths.db_path)
    try:
        connection.executescript(
            """
            CREATE TABLE key_records (
                key_id          TEXT PRIMARY KEY,
                algorithm       TEXT NOT NULL,
                public_key_pem  TEXT NOT NULL,
                status          TEXT NOT NULL CHECK (status IN ('active', 'retired')),
                created_at      TEXT NOT NULL
            );
            CREATE TABLE registrations (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                file_name       TEXT NOT NULL CHECK (length(trim(file_name)) > 0),
                file_path       TEXT NOT NULL CHECK (length(trim(file_path)) > 0),
                registered_at   TEXT NOT NULL,
                digest          TEXT NOT NULL
                                CHECK (length(digest) = 64 AND digest NOT GLOB '*[^0-9a-f]*'),
                signature       TEXT NOT NULL CHECK (length(signature) > 0),
                algorithm       TEXT NOT NULL,
                key_id          TEXT NOT NULL
                                REFERENCES key_records(key_id) ON DELETE RESTRICT
            );
            CREATE TABLE verification_logs (
                id                INTEGER PRIMARY KEY AUTOINCREMENT,
                registration_id   INTEGER NOT NULL
                                  REFERENCES registrations(id) ON DELETE RESTRICT,
                verified_at       TEXT NOT NULL,
                content_result    TEXT NOT NULL CHECK (content_result IN ('一致', '已变化', '未执行')),
                signature_result  TEXT NOT NULL CHECK (signature_result IN ('通过', '失败', '未执行')),
                error_reason      TEXT NOT NULL DEFAULT '',
                duration_ms       INTEGER NOT NULL CHECK (duration_ms >= 0)
            );
            PRAGMA user_version = 1;
            """
        )
        connection.execute(
            "INSERT INTO key_records VALUES (?, 'RSA-PSS-SHA256', 'dummy', 'active', ?)",
            ("a" * 64, "2026-12-20 10:00:00"),
        )
        for index, (name, path) in enumerate(
            [
                ("report.txt", "C:/data/report.txt"),
                ("report.txt", "c:/DATA/report.txt"),
                ("other.txt", "C:/data/other.txt"),
            ],
            start=1,
        ):
            connection.execute(
                "INSERT INTO registrations "
                "(file_name, file_path, registered_at, digest, signature, algorithm, key_id) "
                "VALUES (?, ?, ?, ?, ?, 'RSA-PSS-SHA256', ?)",
                (
                    name,
                    path,
                    f"2026-12-20 10:0{index}:00",
                    f"{index:064x}",
                    "c2ln",
                    "a" * 64,
                ),
            )
        connection.commit()
    finally:
        connection.close()

    database = Database(paths.db_path)
    database.initialize()
    connection = sqlite3.connect(paths.db_path)
    try:
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 2
    finally:
        connection.close()
    documents = database.list_documents()
    if os.name == "nt":
        assert len(documents) == 2
        report_doc = next(
            document
            for document in documents
            if document.path_key.endswith("report.txt")
        )
        assert len(database.list_document_versions(report_doc.id)) == 2
    else:
        # 非 Windows 平台路径键区分大小写，旧记录不按大小写归并。
        assert sum(
            len(database.list_document_versions(document.id))
            for document in documents
        ) == 3
    assert all(
        version.note == "0.3.0 历史登记"
        for document in documents
        for version in database.list_document_versions(document.id)
    )
    assert all(
        database.get_registration(version.registration_id) is not None
        for document in documents
        for version in database.list_document_versions(document.id)
    )
