"""ABE 本地状态库、签发登记和审计事件。

数据库独立于现有 ``app.db``，只保存非密钥元数据、签发摘要和脱敏审计。
不保存属性值、文件内容、口令、msk 或任何可直接使用的密钥分量。
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from ..crypto import load_public_key, public_key_fingerprint
from .errors import ABEStoreError
from ..timeutil import format_timestamp

ABE_DB_VERSION = 2

TRUST_ROLES = {"aa", "sender"}
HISTORY_DIRECTIONS = {"send", "receive"}
HISTORY_STATES = {"published", "decrypted", "registered", "failed"}

EVENT_TYPES = {
    "system_init",
    "key_issue",
    "publish",
    "list",
    "decrypt",
    "key_import",
    "backup",
    "restore",
    "public_key_export",
    "settings",
    "package_import",
    "package_export",
    "public_params_import",
    "public_params_export",
    "trust_import",
}

RESULT_SUCCESS = "success"
RESULT_FAILURE = "failure"
RESULT_PARAMETER_ERROR = "parameter_error"
RESULT_CATEGORIES = {RESULT_SUCCESS, RESULT_FAILURE, RESULT_PARAMETER_ERROR}

ERROR_CATEGORIES = {
    "",
    "invalid_input",
    "invalid_package",
    "invalid_ciphertext",
    "parameter_mismatch",
    "policy_or_ciphertext",
    "integrity",
    "signature_invalid",
    "signer_untrusted",
    "signer_revoked",
    "unsigned_package",
    "io_error",
    "output_error",
    "wrong_password",
    "file_tampered",
    "key_file_error",
    "service_error",
    "unknown",
}

_SCHEMA = """
CREATE TABLE IF NOT EXISTS abe_systems (
    id              INTEGER PRIMARY KEY CHECK (id = 1),
    params_id       TEXT NOT NULL,
    schema_version  INTEGER NOT NULL CHECK (schema_version > 0),
    pk_file         TEXT NOT NULL,
    msk_file        TEXT NOT NULL,
    created_at      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS issued_keys (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    key_id             TEXT NOT NULL UNIQUE,
    recipient_id       TEXT NOT NULL CHECK (length(trim(recipient_id)) > 0),
    params_id          TEXT NOT NULL,
    schema_version     INTEGER NOT NULL CHECK (schema_version > 0),
    attributes_digest  TEXT NOT NULL CHECK (length(attributes_digest) = 64),
    issued_at          TEXT NOT NULL,
    status             TEXT NOT NULL CHECK (status IN ('issued', 'superseded'))
);

CREATE INDEX IF NOT EXISTS idx_issued_keys_recipient
    ON issued_keys(recipient_id, issued_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS audit_events (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    occurred_at      TEXT NOT NULL,
    event_type       TEXT NOT NULL,
    package_id       TEXT NOT NULL DEFAULT '',
    result_category  TEXT NOT NULL
                     CHECK (result_category IN ('success', 'failure', 'parameter_error')),
    error_category   TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_audit_events_time
    ON audit_events(occurred_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS settings (
    key    TEXT PRIMARY KEY,
    value  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS trusted_signers (
    key_id          TEXT NOT NULL,
    role            TEXT NOT NULL CHECK (role IN ('aa', 'sender')),
    label           TEXT NOT NULL DEFAULT '',
    public_key_pem  TEXT NOT NULL,
    added_at        TEXT NOT NULL,
    status          TEXT NOT NULL CHECK (status IN ('trusted', 'revoked')),
    PRIMARY KEY (key_id, role)
);

CREATE TABLE IF NOT EXISTS distribution_history (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    occurred_at     TEXT NOT NULL,
    direction       TEXT NOT NULL CHECK (direction IN ('send', 'receive')),
    package_id      TEXT NOT NULL,
    state           TEXT NOT NULL,
    registration_id INTEGER,
    error_category  TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_distribution_history_time
    ON distribution_history(occurred_at DESC, id DESC);
"""


@dataclass(frozen=True, slots=True)
class AbeSystemRecord:
    params_id: str
    schema_version: int
    pk_file: str
    msk_file: str
    created_at: str


@dataclass(frozen=True, slots=True)
class IssuedKeyRecord:
    id: int
    key_id: str
    recipient_id: str
    params_id: str
    schema_version: int
    attributes_digest: str
    issued_at: str
    status: str


@dataclass(frozen=True, slots=True)
class AuditEvent:
    id: int
    occurred_at: str
    event_type: str
    package_id: str
    result_category: str
    error_category: str


@dataclass(frozen=True, slots=True)
class TrustedSignerRecord:
    key_id: str
    role: str
    label: str
    public_key_pem: str
    added_at: str
    status: str


@dataclass(frozen=True, slots=True)
class DistributionHistoryRecord:
    id: int
    occurred_at: str
    direction: str
    package_id: str
    state: str
    registration_id: int | None
    error_category: str


class AbeStore:
    """本地 ABE SQLite 存储。每个方法使用独立连接，适合单机桌面程序。"""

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
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            with self._connect() as connection:
                version = int(connection.execute("PRAGMA user_version").fetchone()[0])
                if version > ABE_DB_VERSION:
                    raise ABEStoreError(
                        "ABE 本地数据库版本高于当前程序支持的版本，请升级程序或恢复备份。"
                    )
                connection.executescript(_SCHEMA)
                connection.execute(f"PRAGMA user_version = {ABE_DB_VERSION}")
        except ABEStoreError:
            raise
        except sqlite3.Error as exc:
            raise ABEStoreError("无法初始化 ABE 本地数据库。") from exc

    # ------------------------------------------------------------------ 系统

    def get_system(self) -> AbeSystemRecord | None:
        try:
            with self._connect() as connection:
                row = connection.execute(
                    "SELECT * FROM abe_systems WHERE id = 1"
                ).fetchone()
        except sqlite3.Error as exc:
            raise ABEStoreError("无法读取 ABE 系统登记。") from exc
        if row is None:
            return None
        return AbeSystemRecord(
            params_id=row["params_id"],
            schema_version=row["schema_version"],
            pk_file=row["pk_file"],
            msk_file=row["msk_file"],
            created_at=row["created_at"],
        )

    def add_system(self, record: AbeSystemRecord) -> None:
        if not isinstance(record, AbeSystemRecord):
            raise ABEStoreError("ABE 系统记录类型错误。")
        _validate_hex(record.params_id, 64, "参数指纹")
        if (
            not isinstance(record.schema_version, int)
            or isinstance(record.schema_version, bool)
            or record.schema_version < 1
        ):
            raise ABEStoreError("schema_version 必须是正整数。")
        _validate_nonempty_text(record.pk_file, "公钥文件名")
        _validate_nonempty_text(record.msk_file, "主私钥文件名")
        _validate_nonempty_text(record.created_at, "创建时间")
        try:
            with self._connect() as connection:
                if (
                    connection.execute("SELECT 1 FROM abe_systems WHERE id = 1").fetchone()
                    is not None
                ):
                    raise ABEStoreError("ABE 系统已经初始化，不能重复写入。")
                connection.execute(
                    """
                    INSERT INTO abe_systems
                        (id, params_id, schema_version, pk_file, msk_file, created_at)
                    VALUES (1, ?, ?, ?, ?, ?)
                    """,
                    (
                        record.params_id,
                        record.schema_version,
                        record.pk_file,
                        record.msk_file,
                        record.created_at,
                    ),
                )
        except ABEStoreError:
            raise
        except sqlite3.Error as exc:
            raise ABEStoreError("无法保存 ABE 系统登记。") from exc

    # ------------------------------------------------------------ 签发记录

    def add_issued_key(
        self,
        *,
        key_id: str,
        recipient_id: str,
        params_id: str,
        schema_version: int,
        attributes_digest: str,
        issued_at: str,
        status: str = "issued",
    ) -> IssuedKeyRecord:
        _validate_nonempty_text(key_id, "密钥 ID")
        _validate_nonempty_text(recipient_id, "接收者伪标识")
        _validate_hex(params_id, 64, "参数指纹")
        if (
            not isinstance(schema_version, int)
            or isinstance(schema_version, bool)
            or schema_version < 1
        ):
            raise ABEStoreError("schema_version 必须是正整数。")
        _validate_hex(attributes_digest, 64, "属性摘要")
        _validate_nonempty_text(issued_at, "签发时间")
        if status not in {"issued", "superseded"}:
            raise ABEStoreError("签发记录状态不合法。")
        try:
            with self._connect() as connection:
                cursor = connection.execute(
                    """
                    INSERT INTO issued_keys
                        (key_id, recipient_id, params_id, schema_version,
                         attributes_digest, issued_at, status)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        key_id,
                        recipient_id,
                        params_id,
                        schema_version,
                        attributes_digest,
                        issued_at,
                        status,
                    ),
                )
                row = connection.execute(
                    "SELECT * FROM issued_keys WHERE id = ?", (cursor.lastrowid,)
                ).fetchone()
        except sqlite3.Error as exc:
            raise ABEStoreError("无法保存接收者密钥签发记录。") from exc
        if row is None:  # pragma: no cover - 防御性
            raise ABEStoreError("签发记录写入后无法读取。")
        return _issued_key_from_row(row)

    def list_issued_keys(
        self, recipient_id: str | None = None
    ) -> tuple[IssuedKeyRecord, ...]:
        try:
            with self._connect() as connection:
                if recipient_id is None:
                    rows = connection.execute(
                        "SELECT * FROM issued_keys ORDER BY id DESC"
                    ).fetchall()
                else:
                    rows = connection.execute(
                        "SELECT * FROM issued_keys WHERE recipient_id = ? "
                        "ORDER BY id DESC",
                        (recipient_id,),
                    ).fetchall()
        except sqlite3.Error as exc:
            raise ABEStoreError("无法读取接收者密钥签发记录。") from exc
        return tuple(_issued_key_from_row(row) for row in rows)

    # --------------------------------------------------------------- 审计

    def record_audit(
        self,
        event_type: str,
        result_category: str,
        *,
        package_id: str = "",
        error_category: str = "",
    ) -> None:
        if event_type not in EVENT_TYPES:
            raise ABEStoreError("未知的审计事件类型。")
        if result_category not in RESULT_CATEGORIES:
            raise ABEStoreError("未知的审计结果类别。")
        if error_category not in ERROR_CATEGORIES:
            raise ABEStoreError("未知的审计错误类别。")
        if result_category == RESULT_SUCCESS and error_category:
            raise ABEStoreError("成功事件不能带错误类别。")
        if package_id and (
            len(package_id) != 32
            or any(char not in "0123456789abcdef" for char in package_id)
        ):
            raise ABEStoreError("审计包 ID 必须为空或 32 位小写十六进制字符串。")
        try:
            with self._connect() as connection:
                connection.execute(
                    """
                    INSERT INTO audit_events
                        (occurred_at, event_type, package_id, result_category,
                         error_category)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        format_timestamp(),
                        event_type,
                        package_id,
                        result_category,
                        error_category,
                    ),
                )
        except sqlite3.Error as exc:
            raise ABEStoreError("无法写入 ABE 审计事件。") from exc

    def list_audit_events(self, limit: int = 200) -> tuple[AuditEvent, ...]:
        if not isinstance(limit, int) or isinstance(limit, bool) or limit < 1:
            raise ABEStoreError("审计查询数量必须为正整数。")
        try:
            with self._connect() as connection:
                rows = connection.execute(
                    "SELECT * FROM audit_events ORDER BY id DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        except sqlite3.Error as exc:
            raise ABEStoreError("无法读取 ABE 审计事件。") from exc
        return tuple(
            AuditEvent(
                id=row["id"],
                occurred_at=row["occurred_at"],
                event_type=row["event_type"],
                package_id=row["package_id"],
                result_category=row["result_category"],
                error_category=row["error_category"],
            )
            for row in rows
        )

    # ----------------------------------------------------------- 可信签名公钥

    def add_trusted_signer(
        self,
        *,
        key_id: str,
        role: str,
        label: str,
        public_key_pem: str,
        added_at: str | None = None,
    ) -> TrustedSignerRecord:
        """登记一个经用户显式确认的公钥（AA 信任锚或发送者联系人）。"""
        _validate_hex(key_id, 64, "签名公钥指纹")
        if role not in TRUST_ROLES:
            raise ABEStoreError("可信签名公钥角色不合法。")
        if not isinstance(label, str):
            raise ABEStoreError("可信签名公钥标签必须是字符串。")
        if not isinstance(public_key_pem, str) or not public_key_pem.strip():
            raise ABEStoreError("可信签名公钥 PEM 不能为空。")
        try:
            public_key = load_public_key(public_key_pem.encode("ascii"))
        except Exception as exc:
            raise ABEStoreError("可信签名公钥不是有效的 RSA 公钥。") from exc
        if (
            public_key_fingerprint(public_key) != key_id
            or public_key_fingerprint(public_key) != _public_pem_fingerprint(public_key_pem)
        ):
            raise ABEStoreError("可信签名公钥内容与指纹不一致。")
        timestamp = added_at or format_timestamp()
        if not isinstance(timestamp, str) or not timestamp.strip():
            raise ABEStoreError("可信签名公钥登记时间不合法。")
        try:
            with self._connect() as connection:
                connection.execute(
                    """
                    INSERT INTO trusted_signers
                        (key_id, role, label, public_key_pem, added_at, status)
                    VALUES (?, ?, ?, ?, ?, 'trusted')
                    """,
                    (key_id, role, label.strip(), public_key_pem, timestamp),
                )
                row = connection.execute(
                    "SELECT * FROM trusted_signers WHERE key_id = ? AND role = ?",
                    (key_id, role),
                ).fetchone()
        except sqlite3.IntegrityError as exc:
            raise ABEStoreError("该角色下已存在相同指纹的可信签名公钥。") from exc
        except sqlite3.Error as exc:
            raise ABEStoreError("无法保存可信签名公钥。") from exc
        if row is None:  # pragma: no cover - 防御
            raise ABEStoreError("可信签名公钥写入后无法读取。")
        return _trusted_signer_from_row(row)

    def get_trusted_signer(
        self,
        key_id: str,
        *,
        role: str | None = None,
    ) -> TrustedSignerRecord | None:
        _validate_hex(key_id, 64, "签名公钥指纹")
        if role is not None and role not in TRUST_ROLES:
            raise ABEStoreError("可信签名公钥角色不合法。")
        try:
            with self._connect() as connection:
                if role is None:
                    row = connection.execute(
                        "SELECT * FROM trusted_signers WHERE key_id = ?",
                        (key_id,),
                    ).fetchone()
                else:
                    row = connection.execute(
                        "SELECT * FROM trusted_signers WHERE key_id = ? AND role = ?",
                        (key_id, role),
                    ).fetchone()
        except sqlite3.Error as exc:
            raise ABEStoreError("无法读取可信签名公钥。") from exc
        return _trusted_signer_from_row(row) if row is not None else None

    def list_trusted_signers(self, *, role: str | None = None) -> tuple[TrustedSignerRecord, ...]:
        if role is not None and role not in TRUST_ROLES:
            raise ABEStoreError("可信签名公钥角色不合法。")
        try:
            with self._connect() as connection:
                if role is None:
                    rows = connection.execute(
                        "SELECT * FROM trusted_signers ORDER BY label, key_id"
                    ).fetchall()
                else:
                    rows = connection.execute(
                        "SELECT * FROM trusted_signers WHERE role = ? ORDER BY label, key_id",
                        (role,),
                    ).fetchall()
        except sqlite3.Error as exc:
            raise ABEStoreError("无法读取可信签名公钥列表。") from exc
        return tuple(_trusted_signer_from_row(row) for row in rows)

    def set_trusted_signer_status(
        self,
        key_id: str,
        *,
        role: str,
        status: str,
    ) -> None:
        _validate_hex(key_id, 64, "签名公钥指纹")
        if role not in TRUST_ROLES:
            raise ABEStoreError("可信签名公钥角色不合法。")
        if status not in {"trusted", "revoked"}:
            raise ABEStoreError("可信签名公钥状态不合法。")
        try:
            with self._connect() as connection:
                cursor = connection.execute(
                    "UPDATE trusted_signers SET status = ? WHERE key_id = ? AND role = ?",
                    (status, key_id, role),
                )
                if cursor.rowcount != 1:
                    raise ABEStoreError("未找到要更新的可信签名公钥。")
        except ABEStoreError:
            raise
        except sqlite3.Error as exc:
            raise ABEStoreError("无法更新可信签名公钥状态。") from exc

    # ----------------------------------------------------------- 分发历史

    def add_distribution_history(
        self,
        *,
        direction: str,
        package_id: str,
        state: str,
        registration_id: int | None = None,
        error_category: str = "",
        occurred_at: str | None = None,
    ) -> DistributionHistoryRecord:
        """追加本地最小分发历史；不保存路径、属性值或正文。"""
        if direction not in HISTORY_DIRECTIONS:
            raise ABEStoreError("分发历史方向不合法。")
        _validate_hex(package_id, 32, "分发历史包 ID")
        if state not in HISTORY_STATES:
            raise ABEStoreError("分发历史状态不合法。")
        if registration_id is not None and (
            not isinstance(registration_id, int)
            or isinstance(registration_id, bool)
            or registration_id < 1
        ):
            raise ABEStoreError("分发历史引用登记编号不合法。")
        if not isinstance(error_category, str):
            raise ABEStoreError("分发历史错误类别不合法。")
        timestamp = occurred_at or format_timestamp()
        try:
            with self._connect() as connection:
                cursor = connection.execute(
                    """
                    INSERT INTO distribution_history
                        (occurred_at, direction, package_id, state,
                         registration_id, error_category)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        timestamp,
                        direction,
                        package_id,
                        state,
                        registration_id,
                        error_category,
                    ),
                )
                row = connection.execute(
                    "SELECT * FROM distribution_history WHERE id = ?",
                    (cursor.lastrowid,),
                ).fetchone()
        except sqlite3.Error as exc:
            raise ABEStoreError("无法写入分发历史。") from exc
        if row is None:  # pragma: no cover - 防御
            raise ABEStoreError("分发历史写入后无法读取。")
        return _history_from_row(row)

    def list_distribution_history(
        self,
        *,
        direction: str | None = None,
        limit: int = 200,
    ) -> tuple[DistributionHistoryRecord, ...]:
        if direction is not None and direction not in HISTORY_DIRECTIONS:
            raise ABEStoreError("分发历史方向不合法。")
        if not isinstance(limit, int) or isinstance(limit, bool) or limit < 1:
            raise ABEStoreError("分发历史查询数量必须为正整数。")
        try:
            with self._connect() as connection:
                if direction is None:
                    rows = connection.execute(
                        "SELECT * FROM distribution_history ORDER BY id DESC LIMIT ?",
                        (limit,),
                    ).fetchall()
                else:
                    rows = connection.execute(
                        "SELECT * FROM distribution_history WHERE direction = ? "
                        "ORDER BY id DESC LIMIT ?",
                        (direction, limit),
                    ).fetchall()
        except sqlite3.Error as exc:
            raise ABEStoreError("无法读取分发历史。") from exc
        return tuple(_history_from_row(row) for row in rows)

    # --------------------------------------------------------------- 设置

    def get_setting(self, key: str) -> str | None:
        if not isinstance(key, str) or not key:
            raise ABEStoreError("设置项名称不能为空。")
        try:
            with self._connect() as connection:
                row = connection.execute(
                    "SELECT value FROM settings WHERE key = ?", (key,)
                ).fetchone()
        except sqlite3.Error as exc:
            raise ABEStoreError("无法读取 ABE 设置。") from exc
        return str(row["value"]) if row is not None else None

    def set_setting(self, key: str, value: str) -> None:
        if not isinstance(key, str) or not key:
            raise ABEStoreError("设置项名称不能为空。")
        if not isinstance(value, str):
            raise ABEStoreError("设置项值必须是字符串。")
        try:
            with self._connect() as connection:
                connection.execute(
                    """
                    INSERT INTO settings (key, value) VALUES (?, ?)
                    ON CONFLICT(key) DO UPDATE SET value = excluded.value
                    """,
                    (key, value),
                )
        except sqlite3.Error as exc:
            raise ABEStoreError("无法保存 ABE 设置。") from exc


def _validate_hex(value: object, length: int, label: str) -> str:
    if not isinstance(value, str) or len(value) != length:
        raise ABEStoreError(f"{label}必须是 {length} 位小写十六进制字符串。")
    if any(char not in "0123456789abcdef" for char in value):
        raise ABEStoreError(f"{label}必须是 {length} 位小写十六进制字符串。")
    return value


def _validate_nonempty_text(value: object, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ABEStoreError(f"{label}必须是非空字符串。")
    return value


def _issued_key_from_row(row: sqlite3.Row) -> IssuedKeyRecord:
    return IssuedKeyRecord(
        id=row["id"],
        key_id=row["key_id"],
        recipient_id=row["recipient_id"],
        params_id=row["params_id"],
        schema_version=row["schema_version"],
        attributes_digest=row["attributes_digest"],
        issued_at=row["issued_at"],
        status=row["status"],
    )


def _trusted_signer_from_row(row: sqlite3.Row) -> TrustedSignerRecord:
    return TrustedSignerRecord(
        key_id=row["key_id"],
        role=row["role"],
        label=row["label"],
        public_key_pem=row["public_key_pem"],
        added_at=row["added_at"],
        status=row["status"],
    )


def _history_from_row(row: sqlite3.Row) -> DistributionHistoryRecord:
    return DistributionHistoryRecord(
        id=row["id"],
        occurred_at=row["occurred_at"],
        direction=row["direction"],
        package_id=row["package_id"],
        state=row["state"],
        registration_id=row["registration_id"],
        error_category=row["error_category"],
    )


def _public_pem_fingerprint(public_key_pem: str) -> str:
    return public_key_fingerprint(load_public_key(public_key_pem.encode("ascii")))


__all__ = [
    "ABE_DB_VERSION",
    "EVENT_TYPES",
    "RESULT_SUCCESS",
    "RESULT_FAILURE",
    "RESULT_PARAMETER_ERROR",
    "RESULT_CATEGORIES",
    "ERROR_CATEGORIES",
    "TRUST_ROLES",
    "HISTORY_DIRECTIONS",
    "HISTORY_STATES",
    "AbeSystemRecord",
    "IssuedKeyRecord",
    "AuditEvent",
    "TrustedSignerRecord",
    "DistributionHistoryRecord",
    "AbeStore",
]
