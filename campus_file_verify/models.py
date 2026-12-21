"""业务数据模型。"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class KeyRecord:
    """可信公钥记录。私钥不进入数据库。"""

    key_id: str
    algorithm: str
    public_key_pem: str
    status: str
    created_at: str


@dataclass(frozen=True, slots=True)
class Registration:
    """一条定稿登记记录。"""

    id: int
    file_name: str
    file_path: str
    registered_at: str
    digest: str
    signature: str
    algorithm: str
    key_id: str


@dataclass(frozen=True, slots=True)
class VerificationLog:
    """一条核对日志。"""

    id: int
    registration_id: int
    verified_at: str
    content_result: str
    signature_result: str
    error_reason: str
    duration_ms: int


@dataclass(frozen=True, slots=True)
class Document:
    """一个逻辑文件（可包含多个登记版本）。"""

    id: int
    title: str
    path_key: str
    created_at: str


@dataclass(frozen=True, slots=True)
class DocumentVersion:
    """一个逻辑文件下的具体版本，指向一条登记记录。"""

    id: int
    document_id: int
    version_number: int
    registration_id: int
    note: str
    created_at: str
    origin: str
    restored_from_version_id: int | None = None


@dataclass(frozen=True, slots=True)
class VerificationOutcome:
    """一次核对的结果。

    ``log_saved`` 为 ``False`` 时，核对结果本身仍然有效，界面必须单独提示
    “本次记录未保存”。
    """

    registration_id: int
    verified_at: str
    content_result: str
    signature_result: str
    error_reason: str
    message: str
    duration_ms: int
    log_saved: bool = True
    log_error: str = ""
