"""SQLite 数据访问层。

所有连接均显式启用外键约束；写操作在上下文管理器中提交，异常时回滚。
数据库只保存业务元数据、签名和公钥，不保存文件正文或私钥。
"""

from __future__ import annotations

import os
import sqlite3
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path

from .errors import DatabaseError
from .models import Document, DocumentVersion, KeyRecord, Registration, VerificationLog
from .pathkeys import file_path_key

SCHEMA_VERSION = 2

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

CREATE TABLE IF NOT EXISTS documents (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    title     TEXT NOT NULL CHECK (length(trim(title)) > 0),
    path_key  TEXT NOT NULL UNIQUE CHECK (length(trim(path_key)) > 0),
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS document_versions (
    id                        INTEGER PRIMARY KEY AUTOINCREMENT,
    document_id               INTEGER NOT NULL
                              REFERENCES documents(id) ON DELETE RESTRICT,
    version_number            INTEGER NOT NULL CHECK (version_number > 0),
    registration_id           INTEGER NOT NULL UNIQUE
                              REFERENCES registrations(id) ON DELETE RESTRICT,
    note                      TEXT NOT NULL DEFAULT '',
    created_at                TEXT NOT NULL,
    origin                    TEXT NOT NULL
                              CHECK (origin IN ('registered', 'restored')),
    restored_from_version_id  INTEGER
                              REFERENCES document_versions(id) ON DELETE RESTRICT,
    UNIQUE (document_id, version_number)
);

CREATE INDEX IF NOT EXISTS idx_document_versions_document
    ON document_versions(document_id, version_number DESC);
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
        """创建数据库文件并升级旧版本；重复调用不会破坏已有数据。"""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as connection:
            version = int(connection.execute("PRAGMA user_version").fetchone()[0])
            if version > SCHEMA_VERSION:
                raise DatabaseError(
                    "数据库版本高于当前程序支持的版本，请使用更新的程序或从备份恢复。"
                )
            connection.executescript(_SCHEMA)
            if version < 2:
                if not connection.in_transaction:
                    connection.execute("BEGIN IMMEDIATE")
                self._migrate_to_v2(connection)
            connection.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")

    @staticmethod
    def _migrate_to_v2(connection: sqlite3.Connection) -> None:
        """把 0.3.0 的登记记录迁移为逻辑文件版本。

        同一规范化文件路径的历史登记归并为一个逻辑文件的连续版本；旧版本
        没有可恢复的历史快照，后续可在当前文件仍与历史摘要一致时显式补存。
        """
        rows = connection.execute(
            """
            SELECT id, file_name, file_path, registered_at, digest
            FROM registrations
            WHERE id NOT IN (SELECT registration_id FROM document_versions)
            ORDER BY id
            """
        ).fetchall()
        for row in rows:
            try:
                path_key = file_path_key(row["file_path"])
            except ValueError:
                path_key = os.path.normcase(os.path.normpath(str(row["file_path"])))
            document = connection.execute(
                "SELECT id FROM documents WHERE path_key = ?",
                (path_key,),
            ).fetchone()
            if document is None:
                cursor = connection.execute(
                    """
                    INSERT INTO documents (title, path_key, created_at)
                    VALUES (?, ?, ?)
                    """,
                    (row["file_name"], path_key, row["registered_at"]),
                )
                document_id = int(cursor.lastrowid)
            else:
                document_id = int(document["id"])
            next_version = int(
                connection.execute(
                    "SELECT COALESCE(MAX(version_number), 0) + 1 "
                    "FROM document_versions WHERE document_id = ?",
                    (document_id,),
                ).fetchone()[0]
            )
            connection.execute(
                """
                INSERT INTO document_versions
                    (document_id, version_number, registration_id, note,
                     created_at, origin, restored_from_version_id)
                VALUES (?, ?, ?, ?, ?, 'registered', NULL)
                """,
                (
                    document_id,
                    next_version,
                    int(row["id"]),
                    "0.3.0 历史登记",
                    row["registered_at"],
                ),
            )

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

    # --------------------------------------------------------- 文件版本

    def get_document(self, document_id: int) -> Document | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM documents WHERE id = ?", (document_id,)
            ).fetchone()
        return _document_from_row(row) if row is not None else None

    def get_document_by_path_key(self, path_key: str) -> Document | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM documents WHERE path_key = ?", (path_key,)
            ).fetchone()
        return _document_from_row(row) if row is not None else None

    def list_documents(self) -> list[Document]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM documents ORDER BY created_at DESC, id DESC"
            ).fetchall()
        return [_document_from_row(row) for row in rows]

    def list_document_versions(self, document_id: int) -> list[DocumentVersion]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM document_versions WHERE document_id = ? "
                "ORDER BY version_number DESC, id DESC",
                (document_id,),
            ).fetchall()
        return [_document_version_from_row(row) for row in rows]

    def get_document_version(self, version_id: int) -> DocumentVersion | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM document_versions WHERE id = ?", (version_id,)
            ).fetchone()
        return _document_version_from_row(row) if row is not None else None

    def get_version_by_registration(
        self, registration_id: int
    ) -> DocumentVersion | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM document_versions WHERE registration_id = ?",
                (registration_id,),
            ).fetchone()
        return _document_version_from_row(row) if row is not None else None

    def add_registration_version(
        self,
        *,
        file_name: str,
        file_path: str,
        registered_at: str,
        digest: str,
        signature: str,
        algorithm: str,
        key_id: str,
        note: str = "",
        origin: str = "registered",
        restored_from_version_id: int | None = None,
        document_id: int | None = None,
        path_key: str | None = None,
    ) -> tuple[Registration, DocumentVersion]:
        """在同一事务中写入登记记录及其逻辑文件版本。"""
        if not isinstance(note, str) or len(note) > 1000:
            raise DatabaseError("版本说明必须是不超过 1000 字符的文本。")
        if origin not in {"registered", "restored"}:
            raise DatabaseError("版本来源类型不合法。")
        if origin == "restored" and restored_from_version_id is None:
            raise DatabaseError("恢复版本必须记录来源版本。")
        if (
            restored_from_version_id is not None
            and restored_from_version_id < 1
        ):
            raise DatabaseError("恢复来源版本编号不合法。")
        if document_id is None:
            if not isinstance(path_key, str) or not path_key.strip():
                try:
                    path_key = file_path_key(file_path)
                except ValueError as exc:
                    raise DatabaseError("无法确定逻辑文件路径键。") from exc
        try:
            with self._connect() as connection:
                if document_id is not None:
                    document_row = connection.execute(
                        "SELECT * FROM documents WHERE id = ?", (document_id,)
                    ).fetchone()
                    if document_row is None:
                        raise DatabaseError("指定的逻辑文件不存在。")
                    selected_document_id = int(document_row["id"])
                else:
                    assert path_key is not None
                    document_row = connection.execute(
                        "SELECT * FROM documents WHERE path_key = ?", (path_key,)
                    ).fetchone()
                    if document_row is None:
                        cursor = connection.execute(
                            """
                            INSERT INTO documents (title, path_key, created_at)
                            VALUES (?, ?, ?)
                            """,
                            (file_name, path_key, registered_at),
                        )
                        selected_document_id = int(cursor.lastrowid)
                    else:
                        selected_document_id = int(document_row["id"])
                if restored_from_version_id is not None:
                    source_row = connection.execute(
                        "SELECT * FROM document_versions WHERE id = ?",
                        (restored_from_version_id,),
                    ).fetchone()
                    if (
                        source_row is None
                        or int(source_row["document_id"]) != selected_document_id
                    ):
                        raise DatabaseError("恢复来源版本与目标逻辑文件不一致。")
                registration_cursor = connection.execute(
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
                registration_id = int(registration_cursor.lastrowid)
                next_version = int(
                    connection.execute(
                        "SELECT COALESCE(MAX(version_number), 0) + 1 "
                        "FROM document_versions WHERE document_id = ?",
                        (selected_document_id,),
                    ).fetchone()[0]
                )
                version_cursor = connection.execute(
                    """
                    INSERT INTO document_versions
                        (document_id, version_number, registration_id, note,
                         created_at, origin, restored_from_version_id)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        selected_document_id,
                        next_version,
                        registration_id,
                        note,
                        registered_at,
                        origin,
                        restored_from_version_id,
                    ),
                )
                version_id = int(version_cursor.lastrowid)
                registration_row = connection.execute(
                    "SELECT * FROM registrations WHERE id = ?",
                    (registration_id,),
                ).fetchone()
                version_row = connection.execute(
                    "SELECT * FROM document_versions WHERE id = ?",
                    (version_id,),
                ).fetchone()
        except DatabaseError:
            raise
        except sqlite3.Error as exc:
            raise DatabaseError("登记信息或文件版本保存失败。") from exc
        if registration_row is None or version_row is None:  # pragma: no cover
            raise DatabaseError("登记版本写入后无法读取。")
        return (
            _registration_from_row(registration_row),
            _document_version_from_row(version_row),
        )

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


def _document_from_row(row: sqlite3.Row) -> Document:
    return Document(
        id=int(row["id"]),
        title=row["title"],
        path_key=row["path_key"],
        created_at=row["created_at"],
    )


def _document_version_from_row(row: sqlite3.Row) -> DocumentVersion:
    return DocumentVersion(
        id=int(row["id"]),
        document_id=int(row["document_id"]),
        version_number=int(row["version_number"]),
        registration_id=int(row["registration_id"]),
        note=row["note"],
        created_at=row["created_at"],
        origin=row["origin"],
        restored_from_version_id=(
            int(row["restored_from_version_id"])
            if row["restored_from_version_id"] is not None
            else None
        ),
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
