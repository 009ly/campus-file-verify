"""SQLite 数据访问层。

所有连接均显式启用外键约束；写操作在上下文管理器中提交，异常时回滚。
数据库只保存业务元数据、签名和公钥，不保存文件正文或私钥。
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path

from .errors import DatabaseError
from .models import KeyRecord, Registration, VerificationLog

SCHEMA_VERSION = 1

_SCHEMA = """
CREATE TABLE IF NOT EXISTS key_records (
    key_id          TEXT PRIMARY KEY,
    algorithm       TEXT NOT NULL,
    public_key_pem  TEXT NOT NULL,
    status          TEXT NOT NULL CHECK (status IN ('active', 'retired')),
    created_at      TEXT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_key_records_single_active
    ON key_records(status) WHERE status = 'active';

CREATE TABLE IF NOT EXISTS registrations (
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

CREATE INDEX IF NOT EXISTS idx_registrations_registered_at
    ON registrations(registered_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS verification_logs (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    registration_id   INTEGER NOT NULL
                      REFERENCES registrations(id) ON DELETE RESTRICT,
    verified_at       TEXT NOT NULL,
    content_result    TEXT NOT NULL
                      CHECK (content_result IN ('一致', '已变化', '未执行')),
    signature_result  TEXT NOT NULL
                      CHECK (signature_result IN ('通过', '失败', '未执行')),
    error_reason      TEXT NOT NULL DEFAULT '',
    duration_ms       INTEGER NOT NULL CHECK (duration_ms >= 0)
);

CREATE INDEX IF NOT EXISTS idx_verification_logs_registration
    ON verification_logs(registration_id, verified_at DESC, id DESC);
"""


class Database:
    """业务数据仓储。每个方法使用独立连接，适合单机桌面使用。"""

    def __init__(self, db_path: str | Path) -> None:
        self.path = Path(db_path).expanduser().resolve()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(self.path, timeout=5.0)
        connection.row_factory = sqlite3.Row
        try:
            connection.execute("PRAGMA foreign_keys = ON")
            yield connection
            connection.commit()
        except BaseException:
            connection.rollback()
            raise
        finally:
            connection.close()

    def initialize(self) -> None:
        """创建数据库文件与首版表结构，重复调用不会破坏已有数据。"""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as connection:
            version = int(connection.execute("PRAGMA user_version").fetchone()[0])
            if version > SCHEMA_VERSION:
                raise DatabaseError(
                    "数据库版本高于当前程序支持的版本，请使用更新的程序或从备份恢复。"
                )
            connection.executescript(_SCHEMA)
            connection.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")

    # ------------------------------------------------------------------ 密钥

    def add_key_record(
        self,
        record: KeyRecord,
        *,
        retire_key_ids: Sequence[str] = (),
    ) -> None:
        """新增可信公钥，并在同一事务中把旧密钥标记为 retired。"""
        with self._connect() as connection:
            for old_key_id in retire_key_ids:
                connection.execute(
                    "UPDATE key_records SET status = 'retired' WHERE key_id = ?",
                    (old_key_id,),
                )
            connection.execute(
                """
                INSERT INTO key_records
                    (key_id, algorithm, public_key_pem, status, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    record.key_id,
                    record.algorithm,
                    record.public_key_pem,
                    record.status,
                    record.created_at,
                ),
            )

    def get_key(self, key_id: str) -> KeyRecord | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM key_records WHERE key_id = ?", (key_id,)
            ).fetchone()
        return _key_from_row(row) if row is not None else None

    def get_active_key(self) -> KeyRecord | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM key_records WHERE status = 'active'"
            ).fetchone()
        return _key_from_row(row) if row is not None else None

    def list_key_records(self) -> list[KeyRecord]:
        """列出本地密钥记录（含已退役公钥），供密钥状态诊断/备份恢复使用。"""
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM key_records ORDER BY created_at DESC, key_id"
            ).fetchall()
        return [_key_from_row(row) for row in rows]

    # ----------------------------------------------------------- 登记记录

    def add_registration(
        self,
        *,
        file_name: str,
        file_path: str,
        registered_at: str,
        digest: str,
        signature: str,
        algorithm: str,
        key_id: str,
    ) -> Registration:
        with self._connect() as connection:
            cursor = connection.execute(
                """
                INSERT INTO registrations
                    (file_name, file_path, registered_at, digest, signature,
                     algorithm, key_id)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    file_name,
                    file_path,
                    registered_at,
                    digest,
                    signature,
                    algorithm,
                    key_id,
                ),
            )
            row = connection.execute(
                "SELECT * FROM registrations WHERE id = ?", (cursor.lastrowid,)
            ).fetchone()
        if row is None:  # 防御性检查，正常不会发生
            raise sqlite3.DatabaseError("登记记录写入后无法读取。")
        return _registration_from_row(row)

    def get_registration(self, registration_id: int) -> Registration | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM registrations WHERE id = ?", (registration_id,)
            ).fetchone()
        return _registration_from_row(row) if row is not None else None

    def list_registrations(self) -> list[Registration]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM registrations "
                "ORDER BY registered_at DESC, id DESC"
            ).fetchall()
        return [_registration_from_row(row) for row in rows]

    # ----------------------------------------------------------- 核对日志

    def add_verification_log(
        self,
        *,
        registration_id: int,
        verified_at: str,
        content_result: str,
        signature_result: str,
        error_reason: str,
        duration_ms: int,
    ) -> int:
        with self._connect() as connection:
            cursor = connection.execute(
                """
                INSERT INTO verification_logs
                    (registration_id, verified_at, content_result,
                     signature_result, error_reason, duration_ms)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    registration_id,
                    verified_at,
                    content_result,
                    signature_result,
                    error_reason,
                    duration_ms,
                ),
            )
            log_id = cursor.lastrowid
        if log_id is None:
            raise sqlite3.DatabaseError("核对日志写入后未获得日志编号。")
        return int(log_id)

    def list_verification_logs(self, registration_id: int) -> list[VerificationLog]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM verification_logs "
                "WHERE registration_id = ? "
                "ORDER BY verified_at DESC, id DESC",
                (registration_id,),
            ).fetchall()
        return [_log_from_row(row) for row in rows]


def _key_from_row(row: sqlite3.Row) -> KeyRecord:
    return KeyRecord(
        key_id=row["key_id"],
        algorithm=row["algorithm"],
        public_key_pem=row["public_key_pem"],
        status=row["status"],
        created_at=row["created_at"],
    )


def _registration_from_row(row: sqlite3.Row) -> Registration:
    return Registration(
        id=int(row["id"]),
        file_name=row["file_name"],
        file_path=row["file_path"],
        registered_at=row["registered_at"],
        digest=row["digest"],
        signature=row["signature"],
        algorithm=row["algorithm"],
        key_id=row["key_id"],
    )


def _log_from_row(row: sqlite3.Row) -> VerificationLog:
    return VerificationLog(
        id=int(row["id"]),
        registration_id=int(row["registration_id"]),
        verified_at=row["verified_at"],
        content_result=row["content_result"],
        signature_result=row["signature_result"],
        error_reason=row["error_reason"],
        duration_ms=int(row["duration_ms"]),
    )
