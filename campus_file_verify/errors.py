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
