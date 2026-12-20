"""ABE 子系统的异常类型。"""

from __future__ import annotations

from ..errors import AppError


class ABEError(AppError):
    """ABE 扩展所有可预期错误的基类，可被界面统一捕获。"""


class ABEBackendError(ABEError):
    """配对后端不可用或内部调用失败。"""


class ABEValidationError(ABEError):
    """输入、密钥、密文或序列化数据不符合约定。"""


class InvalidAttributeError(ABEValidationError):
    """属性编码或属性集合不合法。"""


class InvalidPolicyError(ABEValidationError):
    """访问策略结构不合法。"""


class InvalidEncodingError(ABEValidationError):
    """群元素/标量编码长度或格式不合法。"""


class RandomnessError(ABEError):
    """随机源不可用或注入的测试随机源返回值不合法。"""


class DecryptionError(ABEError):
    """无法恢复明文消息。"""


class PolicyNotSatisfiedError(DecryptionError):
    """密文属性集合不满足密钥所绑定的访问策略。"""


class InvalidPublicHeaderError(ABEValidationError):
    """公开头字段、属性名称列表或分支选择不符合约束。"""


class ABEEnvelopeError(ABEValidationError):
    """密文包格式、版本或分节结构不合法。"""


class ABEHybridError(ABEValidationError):
    """混合加密数据或清单不合法。"""


class ABEKeyFileError(ABEValidationError):
    """密钥文件口令错误、格式错误或被篡改。"""


class ABEAuthorityError(ABEError):
    """属性权威初始化、签发或恢复失败。"""


class ABEStoreError(ABEError):
    """ABE 本地状态库不可用或版本不兼容。"""


class ABEServiceError(ABEError):
    """发布、列表或解密服务无法完成。"""


class ABEDecryptError(ABEError):
    """面向用户的统一解密失败；内部审计可记录更细类别。"""

    def __init__(self, message: str, *, category: str = "decrypt_failed") -> None:
        super().__init__(message)
        self.category = category


class ABEFileError(ABEError):
    """ABE 文件读写失败。"""
