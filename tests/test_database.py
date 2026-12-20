"""SQLite 数据访问层测试：约束、外键、版本与持久化。"""

from __future__ import annotations

import sqlite3

import pytest

from campus_file_verify.bootstrap import Application, build_application
from campus_file_verify.config import AppPaths
from campus_file_verify.database import SCHEMA_VERSION, Database
from campus_file_verify.errors import DatabaseError


def _table_names(database: Database) -> set[str]:
    connection = sqlite3.connect(database.path)
    try:
        rows = connection.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'"
        ).fetchall()
    finally:
        connection.close()
    return {row[0] for row in rows}


def test_initialize_creates_expected_tables_and_version(application: Application) -> None:
    assert _table_names(application.database) >= {
        "key_records",
        "registrations",
        "verification_logs",
    }
    connection = sqlite3.connect(application.database.path)
    try:
        assert connection.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION
    finally:
        connection.close()


def test_foreign_keys_are_enforced(application: Application) -> None:
    with pytest.raises(sqlite3.IntegrityError):
        application.database.add_registration(
            file_name="x.txt",
            file_path="C:/not-exist/x.txt",
            registered_at="2026-12-17 12:00:00",
            digest="0" * 64,
            signature="AAAA",
            algorithm="RSA-PSS-SHA256",
            key_id="not-a-trusted-key",
        )
    with pytest.raises(sqlite3.IntegrityError):
        application.database.add_verification_log(
            registration_id=99999,
            verified_at="2026-12-17 12:00:00",
            content_result="未执行",
            signature_result="未执行",
            error_reason="测试",
            duration_ms=0,
        )


def test_result_columns_are_constrained(
    application: Application,
    sample_file,
) -> None:
    registration = application.registration_service.register_file(sample_file)
    with pytest.raises(sqlite3.IntegrityError):
        application.database.add_verification_log(
            registration_id=registration.id,
            verified_at="2026-12-17 12:00:00",
            content_result="未知结果",
            signature_result="未执行",
            error_reason="",
            duration_ms=0,
        )


def test_initialize_again_preserves_existing_records(
    application: Application,
    sample_file,
) -> None:
    application.registration_service.register_file(sample_file)
    application.database.initialize()
    records = application.database.list_registrations()
    assert len(records) == 1
    assert records[0].file_name == sample_file.name


def test_newer_database_version_is_rejected(application: Application) -> None:
    connection = sqlite3.connect(application.database.path)
    try:
        connection.execute("PRAGMA user_version = 99")
        connection.commit()
    finally:
        connection.close()

    with pytest.raises(DatabaseError):
        application.database.initialize()


def test_database_initialize_creates_parent_directory(tmp_path) -> None:
    db = Database(tmp_path / "nested" / "app.db")
    db.initialize()
    assert db.path.is_file()


def test_build_application_reuses_existing_database_and_key(
    tmp_path,
) -> None:
    paths = AppPaths(tmp_path / "data")
    first = build_application(paths)
    second = build_application(paths)

    assert first.active_key.key_id == second.active_key.key_id
    assert first.paths.data_dir == second.paths.data_dir
    assert len(first.database.list_registrations()) == 0
