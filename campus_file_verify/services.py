"""业务服务层：定稿登记、文件核对与历史日志。

界面层不直接计算摘要或验签，而是调用这里的服务；路由/展示、业务规则和
数据访问因此保持分离，也便于在没有图形界面的情况下编写测试。
"""

from __future__ import annotations

import sqlite3
import time
from datetime import datetime
from pathlib import Path

from .crypto import (
    ALGORITHM,
    load_public_key,
    public_key_fingerprint,
    sha256_file,
    sign_digest,
    verify_digest,
)
from .database import Database
from .errors import (
    FileReadError,
    KeyUnavailableError,
    RegistrationError,
    RegistrationNotFoundError,
    SignatureDataError,
    SigningError,
)
from .keys import KeyManager
from .models import Registration, VerificationOutcome
from .timeutil import format_timestamp

CONTENT_SAME = "一致"
CONTENT_CHANGED = "已变化"
NOT_EXECUTED = "未执行"
SIGNATURE_PASSED = "通过"
SIGNATURE_FAILED = "失败"


def _describe_read_error(exc: OSError) -> str:
    """把常见的文件读取异常转换为可操作的中文提示。"""
    if isinstance(exc, FileNotFoundError):
        return "文件不存在，请检查路径或文件是否已被移动、改名。"
    if isinstance(exc, IsADirectoryError):
        return "所选路径不是文件，请检查路径。"
    if isinstance(exc, PermissionError):
        return "无法读取文件，请检查文件访问权限。"
    detail = getattr(exc, "strerror", None) or str(exc)
    return f"文件读取失败：{detail}"


def _compose_message(content_result: str, signature_result: str, reason: str) -> str:
    """把两项分离的检查结果组合成面向用户的说明。"""
    if content_result == NOT_EXECUTED:
        return f"文件无法读取，两项检查均未执行：{reason}"
    if signature_result == NOT_EXECUTED:
        return f"内容校验已完成（{content_result}）；验签未执行：{reason}"
    if content_result == CONTENT_SAME and signature_result == SIGNATURE_PASSED:
        return "内容与定稿一致，签名验证通过。"
    if content_result == CONTENT_SAME and signature_result == SIGNATURE_FAILED:
        if reason:
            return f"内容与定稿一致，但签名验证失败：{reason}"
        return "内容与定稿一致，但签名验证失败。"
    if content_result == CONTENT_CHANGED and signature_result == SIGNATURE_FAILED:
        return "当前文件内容与定稿不一致，签名验证失败。"
    if content_result == CONTENT_CHANGED and signature_result == SIGNATURE_PASSED:
        return "当前文件内容与定稿不一致，但签名验证通过，请复核登记与验签数据。"
    return "核对已完成，请查看两项结果。"


class RegistrationService:
    """FR-01：登记定稿并生成数字签名。"""

    def __init__(self, database: Database, key_manager: KeyManager) -> None:
        self.database = database
        self.key_manager = key_manager

    def register_file(
        self,
        file_path: str | Path,
        *,
        now: datetime | None = None,
    ) -> Registration:
        """读取本地文件、计算摘要、签名，并在成功后保存登记记录。

        文件读取、签名或数据库写入任一步骤失败都不会产生登记记录。
        原始文件始终只读。
        """
        raw_path = str(file_path).strip()
        if not raw_path:
            raise FileReadError("请先选择需要登记的文件。")

        try:
            resolved = Path(raw_path).expanduser().resolve(strict=True)
        except FileNotFoundError as exc:
            raise FileReadError("文件不存在，请检查路径或文件是否已被移动、改名。") from exc
        except PermissionError as exc:
            raise FileReadError("无法读取文件，请检查文件访问权限。") from exc
        except (OSError, RuntimeError) as exc:
            if isinstance(exc, OSError):
                raise FileReadError(_describe_read_error(exc)) from exc
            raise FileReadError(f"文件路径无法解析：{exc}") from exc

        if resolved.is_dir():
            raise FileReadError("所选路径不是文件。")

        try:
            digest = sha256_file(resolved)
        except OSError as exc:
            raise FileReadError(_describe_read_error(exc)) from exc

        try:
            key_record, private_key = self.key_manager.get_signing_key()
        except KeyUnavailableError as exc:
            raise SigningError(str(exc)) from exc

        try:
            signature = sign_digest(private_key, digest)
        except Exception as exc:
            raise SigningError("签名生成失败，本次登记未生效。") from exc

        try:
            return self.database.add_registration(
                file_name=resolved.name,
                file_path=str(resolved),
                registered_at=format_timestamp(now),
                digest=digest,
                signature=signature,
                algorithm=ALGORITHM,
                key_id=key_record.key_id,
            )
        except sqlite3.Error as exc:
            raise RegistrationError("登记信息保存失败，本次登记未生效。") from exc


class VerificationService:
    """FR-03 至 FR-06：内容比对、验签、结果说明与核对日志。"""

    def __init__(self, database: Database) -> None:
        self.database = database

    def verify(
        self,
        registration_id: int,
        *,
        now: datetime | None = None,
    ) -> VerificationOutcome:
        """按登记路径重新读取文件并核对；无论如何都尝试追加核对日志。"""
        started = time.perf_counter()
        verified_at = format_timestamp(now)

        registration = self.database.get_registration(registration_id)
        if registration is None:
            raise RegistrationNotFoundError("指定的登记记录不存在。")

        content_result, signature_result, error_reason = self._evaluate(registration)
        message = _compose_message(content_result, signature_result, error_reason)
        duration_ms = max(0, round((time.perf_counter() - started) * 1000))

        log_saved = True
        log_error = ""
        try:
            self.database.add_verification_log(
                registration_id=registration.id,
                verified_at=verified_at,
                content_result=content_result,
                signature_result=signature_result,
                error_reason=error_reason,
                duration_ms=duration_ms,
            )
        except sqlite3.Error:
            # FR-05/容错要求：日志保存失败不能覆盖本次核对结论。
            log_saved = False
            log_error = "本次记录未保存：核对日志写入数据库失败。"

        return VerificationOutcome(
            registration_id=registration.id,
            verified_at=verified_at,
            content_result=content_result,
            signature_result=signature_result,
            error_reason=error_reason,
            message=message,
            duration_ms=duration_ms,
            log_saved=log_saved,
            log_error=log_error,
        )

    def _evaluate(self, registration: Registration) -> tuple[str, str, str]:
        current_path = Path(registration.file_path)
        if current_path.is_dir():
            reason = "登记路径当前指向文件夹，无法读取文件。请检查文件位置。"
            return NOT_EXECUTED, NOT_EXECUTED, reason

        try:
            current_digest = sha256_file(current_path)
        except OSError as exc:
            reason = _describe_read_error(exc)
            return NOT_EXECUTED, NOT_EXECUTED, reason

        content_result = (
            CONTENT_SAME if current_digest == registration.digest else CONTENT_CHANGED
        )
        signature_result, signature_reason = self._verify_signature(
            registration, current_digest
        )
        return content_result, signature_result, signature_reason

    def _verify_signature(
        self,
        registration: Registration,
        current_digest: str,
    ) -> tuple[str, str]:
        key_record = self.database.get_key(registration.key_id)
        if key_record is None:
            return NOT_EXECUTED, "未找到与登记记录关联的可信公钥。"

        if (
            registration.algorithm != ALGORITHM
            or key_record.algorithm != ALGORITHM
            or registration.algorithm != key_record.algorithm
        ):
            return (
                NOT_EXECUTED,
                f"登记记录使用的签名算法（{registration.algorithm}）不受支持或记录不一致。",
            )

        try:
            public_key = load_public_key(key_record.public_key_pem.encode("ascii"))
        except Exception:
            return NOT_EXECUTED, "可信公钥数据无法读取或格式无效。"

        if public_key_fingerprint(public_key) != key_record.key_id:
            return NOT_EXECUTED, "可信公钥与其公钥标识不匹配。"

        try:
            valid = verify_digest(public_key, current_digest, registration.signature)
        except SignatureDataError as exc:
            return SIGNATURE_FAILED, str(exc)

        if valid:
            return SIGNATURE_PASSED, ""
        return SIGNATURE_FAILED, ""
