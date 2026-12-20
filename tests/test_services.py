"""业务服务层测试，覆盖 SRS 的 FR-01 至 FR-07 与关键异常分支。"""

from __future__ import annotations

import sqlite3
from datetime import datetime
from pathlib import Path

import pytest

from campus_file_verify.bootstrap import Application, build_application
from campus_file_verify.config import AppPaths
from campus_file_verify.crypto import (
    ALGORITHM,
    generate_key_pair,
    load_public_key,
    public_key_fingerprint,
    public_key_to_pem,
    sha256_bytes,
    verify_digest,
)
from campus_file_verify.errors import (
    FileReadError,
    RegistrationError,
    RegistrationNotFoundError,
    SigningError,
)
from campus_file_verify.models import KeyRecord


def _execute_sql(
    application: Application,
    sql: str,
    parameters: tuple = (),
    *,
    enable_foreign_keys: bool = True,
) -> None:
    connection = sqlite3.connect(application.paths.db_path)
    try:
        if enable_foreign_keys:
            connection.execute("PRAGMA foreign_keys = ON")
        else:
            connection.execute("PRAGMA foreign_keys = OFF")
        connection.execute(sql, parameters)
        connection.commit()
    finally:
        connection.close()


# ------------------------------------------------------------------ FR-01


def test_fr01_register_persists_required_fields_and_keeps_source(
    application: Application,
    sample_file: Path,
) -> None:
    original = sample_file.read_bytes()
    record = application.registration_service.register_file(
        sample_file, now=datetime(2026, 12, 17, 12, 34, 56)
    )

    assert record.id == 1
    assert record.file_name == sample_file.name
    assert record.file_path == str(sample_file.resolve())
    assert record.registered_at == "2026-12-17 12:34:56"
    assert record.digest == sha256_bytes(original)
    assert len(record.digest) == 64
    assert int(record.digest, 16) >= 0
    assert record.algorithm == ALGORITHM
    assert record.key_id == application.active_key.key_id
    assert record.signature
    assert sample_file.read_bytes() == original

    public_key = load_public_key(application.active_key.public_key_pem.encode("ascii"))
    assert verify_digest(public_key, record.digest, record.signature) is True

    stored = application.database.get_registration(record.id)
    assert stored == record
    assert application.database.list_registrations() == [record]


def test_fr01_missing_and_directory_paths_fail_without_registration(
    application: Application,
    tmp_path: Path,
) -> None:
    with pytest.raises(FileReadError, match="不存在"):
        application.registration_service.register_file(tmp_path / "missing.txt")
    with pytest.raises(FileReadError, match="不是文件"):
        application.registration_service.register_file(tmp_path)

    assert application.database.list_registrations() == []


def test_fr01_signing_failure_leaves_no_partial_record(
    application: Application,
    sample_file: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fail_signing(*_args, **_kwargs):
        raise RuntimeError("模拟签名失败")

    monkeypatch.setattr("campus_file_verify.services.sign_digest", fail_signing)

    with pytest.raises(SigningError):
        application.registration_service.register_file(sample_file)
    assert application.database.list_registrations() == []


def test_fr01_missing_private_key_fails_without_rotation(
    application: Application,
    sample_file: Path,
) -> None:
    private_path = application.key_manager.private_key_path(application.active_key.key_id)
    private_path.unlink()

    with pytest.raises(SigningError):
        application.registration_service.register_file(sample_file)

    assert application.database.list_registrations() == []
    assert application.database.get_active_key() == application.active_key


def test_fr01_database_write_failure_leaves_no_record(
    application: Application,
    sample_file: Path,
) -> None:
    _execute_sql(
        application,
        """
        CREATE TRIGGER simulate_registration_failure
        BEFORE INSERT ON registrations
        BEGIN
            SELECT RAISE(ABORT, 'simulated failure');
        END;
        """,
    )

    with pytest.raises(RegistrationError):
        application.registration_service.register_file(sample_file)
    assert application.database.list_registrations() == []


# ------------------------------------------------------------ FR-02、FR-03


def test_fr02_same_name_files_in_different_paths_are_separate_records(
    application: Application,
    tmp_path: Path,
) -> None:
    first_dir = tmp_path / "一稿"
    second_dir = tmp_path / "二稿"
    first_dir.mkdir()
    second_dir.mkdir()
    first = first_dir / "同名报告.txt"
    second = second_dir / "同名报告.txt"
    first.write_text("第一份内容", encoding="utf-8")
    second.write_text("第二份内容", encoding="utf-8")

    first_record = application.registration_service.register_file(first)
    second_record = application.registration_service.register_file(second)

    assert first_record.id != second_record.id
    assert first_record.file_name == second_record.file_name
    assert first_record.file_path != second_record.file_path

    records = application.database.list_registrations()
    assert len(records) == 2
    assert {record.id for record in records} == {first_record.id, second_record.id}

    first_outcome = application.verification_service.verify(first_record.id)
    second_outcome = application.verification_service.verify(second_record.id)
    assert first_outcome.content_result == "一致"
    assert second_outcome.content_result == "一致"


def test_fr03_fr04_original_file_passes_both_checks(application, sample_file) -> None:
    original = sample_file.read_bytes()
    record = application.registration_service.register_file(sample_file)

    outcome = application.verification_service.verify(
        record.id, now=datetime(2026, 12, 17, 12, 35, 0)
    )

    assert outcome.content_result == "一致"
    assert outcome.signature_result == "通过"
    assert outcome.error_reason == ""
    assert outcome.message == "内容与定稿一致，签名验证通过。"
    assert outcome.log_saved is True
    assert outcome.log_error == ""
    assert outcome.duration_ms >= 0
    assert outcome.verified_at == "2026-12-17 12:35:00"
    assert sample_file.read_bytes() == original


def test_fr03_fr04_one_byte_change_fails_both_checks(application, sample_file) -> None:
    application.registration_service.register_file(sample_file)
    content = bytearray(sample_file.read_bytes())
    content[0] ^= 0x01
    sample_file.write_bytes(bytes(content))

    outcome = application.verification_service.verify(1)

    assert outcome.content_result == "已变化"
    assert outcome.signature_result == "失败"
    assert "不一致" in outcome.message
    assert "签名验证失败" in outcome.message
    assert outcome.log_saved is True


# ------------------------------------------------------------------ FR-04


def test_fr04_wrong_trusted_public_key_fails_signature_while_content_matches(
    application: Application,
    sample_file: Path,
) -> None:
    record = application.registration_service.register_file(sample_file)

    other_private_key = generate_key_pair()
    other_public_key = other_private_key.public_key()
    other_record = KeyRecord(
        key_id=public_key_fingerprint(other_public_key),
        algorithm=ALGORITHM,
        public_key_pem=public_key_to_pem(other_public_key).decode("ascii"),
        status="retired",
        created_at="2026-12-17 12:00:00",
    )
    application.database.add_key_record(other_record)
    # 模拟把该登记记录的可信公钥换成另一把公钥，原签名并未改变。
    _execute_sql(
        application,
        "UPDATE registrations SET key_id = ? WHERE id = ?",
        (other_record.key_id, record.id),
    )

    outcome = application.verification_service.verify(record.id)

    assert outcome.content_result == "一致"
    assert outcome.signature_result == "失败"
    assert outcome.error_reason == ""
    assert "签名验证失败" in outcome.message


def test_fr04_unavailable_public_key_keeps_content_result_but_skips_signature(
    application: Application,
    sample_file: Path,
) -> None:
    record = application.registration_service.register_file(sample_file)
    _execute_sql(
        application,
        "UPDATE key_records SET public_key_pem = ? WHERE key_id = ?",
        ("这不是公钥", record.key_id),
    )

    outcome = application.verification_service.verify(record.id)

    assert outcome.content_result == "一致"
    assert outcome.signature_result == "未执行"
    assert "公钥" in outcome.error_reason
    assert "验签未执行" in outcome.message
    stored_logs = application.database.list_verification_logs(record.id)
    assert len(stored_logs) == 1
    assert stored_logs[0].signature_result == "未执行"
    assert "公钥" in stored_logs[0].error_reason


def test_fr04_damaged_saved_signature_is_reported_as_explicit_failure(
    application: Application,
    sample_file: Path,
) -> None:
    record = application.registration_service.register_file(sample_file)
    _execute_sql(
        application,
        "UPDATE registrations SET signature = ? WHERE id = ?",
        ("not-base64!!!", record.id),
    )

    outcome = application.verification_service.verify(record.id)

    assert outcome.content_result == "一致"
    assert outcome.signature_result == "失败"
    assert "签名" in outcome.error_reason


# ------------------------------------------------------------------ FR-05


def test_fr05_missing_file_marks_both_checks_not_executed_and_writes_log(
    application: Application,
    sample_file: Path,
) -> None:
    record = application.registration_service.register_file(sample_file)
    sample_file.unlink()

    outcome = application.verification_service.verify(record.id)

    assert outcome.content_result == "未执行"
    assert outcome.signature_result == "未执行"
    assert "不存在" in outcome.error_reason
    assert "两项检查均未执行" in outcome.message

    logs = application.database.list_verification_logs(record.id)
    assert len(logs) == 1
    assert logs[0].content_result == "未执行"
    assert logs[0].signature_result == "未执行"
    assert "不存在" in logs[0].error_reason


def test_fr05_path_replaced_by_directory_is_treated_as_unreadable(
    application: Application,
    sample_file: Path,
) -> None:
    record = application.registration_service.register_file(sample_file)
    sample_file.unlink()
    sample_file.mkdir()

    outcome = application.verification_service.verify(record.id)

    assert outcome.content_result == "未执行"
    assert outcome.signature_result == "未执行"
    assert "文件夹" in outcome.error_reason
    assert len(application.database.list_verification_logs(record.id)) == 1


def test_fr05_log_write_failure_keeps_result_and_reports_not_saved(
    application: Application,
    sample_file: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    record = application.registration_service.register_file(sample_file)

    def fail_log(**_kwargs):
        raise sqlite3.OperationalError("模拟数据库写入失败")

    monkeypatch.setattr(application.database, "add_verification_log", fail_log)

    outcome = application.verification_service.verify(record.id)

    assert outcome.content_result == "一致"
    assert outcome.signature_result == "通过"
    assert outcome.log_saved is False
    assert "本次记录未保存" in outcome.log_error
    assert application.database.list_verification_logs(record.id) == []


# ------------------------------------------------------------ FR-06、FR-07


def test_fr06_every_verification_appends_a_log_newest_first(
    application: Application,
    sample_file: Path,
) -> None:
    record = application.registration_service.register_file(sample_file)
    application.verification_service.verify(
        record.id, now=datetime(2026, 12, 17, 10, 0, 0)
    )
    sample_file.write_text("已修改的内容", encoding="utf-8")
    application.verification_service.verify(
        record.id, now=datetime(2026, 12, 17, 11, 0, 0)
    )

    logs = application.database.list_verification_logs(record.id)

    assert len(logs) == 2
    assert [log.verified_at for log in logs] == [
        "2026-12-17 11:00:00",
        "2026-12-17 10:00:00",
    ]
    assert logs[0].id > logs[1].id
    assert (logs[1].content_result, logs[1].signature_result) == ("一致", "通过")
    assert (logs[0].content_result, logs[0].signature_result) == ("已变化", "失败")


def test_fr07_history_is_filtered_by_registration(
    application: Application,
    tmp_path: Path,
) -> None:
    first = tmp_path / "first.txt"
    second = tmp_path / "second.txt"
    first.write_text("第一个文件", encoding="utf-8")
    second.write_text("第二个文件", encoding="utf-8")
    first_record = application.registration_service.register_file(first)
    second_record = application.registration_service.register_file(second)

    application.verification_service.verify(first_record.id)

    assert len(application.database.list_verification_logs(first_record.id)) == 1
    assert application.database.list_verification_logs(second_record.id) == []


def test_fr06_verification_of_unknown_registration_does_not_write_log(
    application: Application,
) -> None:
    with pytest.raises(RegistrationNotFoundError):
        application.verification_service.verify(999)
    connection = sqlite3.connect(application.paths.db_path)
    try:
        count = connection.execute(
            "SELECT COUNT(*) FROM verification_logs"
        ).fetchone()[0]
    finally:
        connection.close()
    assert count == 0


# ------------------------------------------------------- 持久化与安全约束


def test_restart_keeps_registration_and_signature_verifiable(tmp_path: Path) -> None:
    paths = AppPaths(tmp_path / "data")
    application = build_application(paths)
    source = tmp_path / "重启测试.txt"
    source.write_text("重启后仍应通过核对", encoding="utf-8")
    record = application.registration_service.register_file(source)

    reopened = build_application(paths)
    stored = reopened.database.get_registration(record.id)
    outcome = reopened.verification_service.verify(record.id)

    assert stored == record
    assert outcome.content_result == "一致"
    assert outcome.signature_result == "通过"


def test_database_never_stores_file_body_or_private_key(
    application: Application,
    tmp_path: Path,
) -> None:
    marker = "SENSITIVE-FILE-CONTENT-MARKER-9d1f3c"
    source = tmp_path / "只登记路径.txt"
    source.write_text(marker, encoding="utf-8")
    record = application.registration_service.register_file(source)
    application.verification_service.verify(record.id)

    database_bytes = application.paths.db_path.read_bytes()

    assert marker.encode("utf-8") not in database_bytes
    assert b"BEGIN PRIVATE KEY" not in database_bytes
    assert b"BEGIN PUBLIC KEY" in database_bytes
    assert application.key_manager.private_key_path(application.active_key.key_id).is_file()


def test_second_application_instance_does_not_create_extra_active_key(
    application: Application,
) -> None:
    first_key = application.active_key
    second = build_application(application.paths)
    assert second.active_key == first_key
    connection = sqlite3.connect(application.paths.db_path)
    try:
        active_count = connection.execute(
            "SELECT COUNT(*) FROM key_records WHERE status = 'active'"
        ).fetchone()[0]
    finally:
        connection.close()
    assert active_count == 1
