"""可预期的业务异常。

界面层只需要捕获 :class:`AppError`，即可得到面向用户的中文错误提示。
"""

from __future__ import annotations


class AppError(Exception):
    """所有可直接展示给用户的业务错误的基类。"""


class DatabaseError(AppError):
    """本地数据库不可用或版本不兼容。"""


class FileReadError(AppError):
    """源文件无法读取。"""


class KeyProtectionError(AppError):
    """OS 密钥保管库不可用或私钥文件保护格式错误。"""


class SigningError(AppError):
    """私钥不可用或签名生成失败。"""


class RegistrationError(AppError):
    """登记信息保存失败。"""


class KeyUnavailableError(AppError):
    """可信公钥不可用。"""


class SignatureDataError(AppError):
    """登记时保存的签名数据无法解析。"""


class RegistrationNotFoundError(AppError):
    """登记编号不存在。"""


class ReceiptError(AppError):
    """签收回执格式、签名、信任或本地包关联错误。"""

    category = "receipt_invalid"


class ReceiptValidationError(ReceiptError):
    """回执文件格式或字段不合法。"""


class ReceiptSignatureError(ReceiptError):
    """回执数字签名无效。"""


class ReceiptTrustError(ReceiptError):
    """接收者签收公钥未知、已撤销或与回执不匹配。"""

    def __init__(self, message: str, *, category: str = "receipt_untrusted") -> None:
        super().__init__(message)
        self.category = category


class ReceiptPackageError(ReceiptError):
    """本机没有对应发件记录或发件元数据不匹配。"""

    category = "receipt_package_mismatch"


class ReceiptConflictError(ReceiptError):
    """同一回执编号出现不同内容。"""

    category = "receipt_conflict"


class VerificationCredentialError(AppError):
    """独立离线文件验证凭证错误。"""

    category = "credential_invalid"


class CredentialValidationError(VerificationCredentialError):
    """凭证格式或字段不合法。"""


class CredentialSignatureError(VerificationCredentialError):
    """凭证数字签名无效。"""


class CredentialTrustError(VerificationCredentialError):
    """凭证签名公钥未获得独立可信确认。"""

    category = "credential_untrusted"


class DocumentVersionError(AppError):
    """文件版本、快照或历史恢复错误。"""


class SnapshotError(AppError):
    """历史文件快照不可用或保护失败。"""


class SnapshotIntegrityError(SnapshotError):
    """历史文件快照损坏、被篡改或摘要不一致。"""
