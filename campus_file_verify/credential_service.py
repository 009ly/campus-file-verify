"""文件验证凭证的业务层：为本地文件签发凭证并离线验证。

签名公钥从不随凭证一起被信任。签发端使用当前本地签名身份；验证端必须
另行提供从可信渠道得到的 RSA 公钥 PEM，并核对指纹一致。
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from .crypto import sha256_file
from .errors import (
    CredentialSignatureError,
    FileReadError,
    CredentialValidationError,
)
from .signing import Signer
from .verification_credentials import (
    VerificationCredential,
    build_credential,
    read_credential_file,
    read_public_key_file,
    sanitize_file_name,
    verify_credential_signature,
    write_credential_file,
)


@dataclass(frozen=True, slots=True)
class CredentialIssueResult:
    credential: VerificationCredential
    path: Path
    source_path: Path
    source_size: int
    source_sha256: str


@dataclass(frozen=True, slots=True)
class CredentialVerificationResult:
    credential: VerificationCredential
    file_path: Path
    trusted_public_key_path: Path
    trusted_public_key_id: str
    file_exists: bool
    actual_size: int | None
    actual_sha256: str
    size_matches: bool
    sha256_matches: bool

    @property
    def ok(self) -> bool:
        return (
            self.file_exists
            and self.size_matches
            and self.sha256_matches
        )


class CredentialService:
    """签发与验证文件验证凭证；不读写数据库，也不依赖 ABE 状态。"""

    def __init__(
        self,
        signer_provider: Callable[[], Signer] | None = None,
    ) -> None:
        self.signer_provider = signer_provider

    def issue_file(
        self,
        source_path: str | Path,
        output_path: str | Path,
        *,
        overwrite: bool = False,
        created_at: str | None = None,
    ) -> CredentialIssueResult:
        raw = str(source_path).strip()
        if not raw:
            raise FileReadError("请先选择需要签发验证凭证的文件。")
        try:
            source = Path(raw).expanduser().resolve(strict=True)
        except FileNotFoundError as exc:
            raise FileReadError("文件不存在，请检查路径是否已被移动或改名。") from exc
        except PermissionError as exc:
            raise FileReadError("无法读取文件，请检查文件访问权限。") from exc
        except OSError as exc:
            raise FileReadError("无法读取文件或路径无效。") from exc
        if not source.is_file():
            raise FileReadError("所选路径不是文件。")
        if self.signer_provider is None:
            raise CredentialSignatureError(
                "当前数据目录未接入本地签名身份，无法签发验证凭证。"
            )
        try:
            signer = self.signer_provider()
        except Exception as exc:
            raise CredentialSignatureError(
                f"当前数据目录的签名密钥不可用，无法签发验证凭证：{exc}"
            ) from exc
        try:
            size = source.stat().st_size
            digest = sha256_file(source)
        except OSError as exc:
            raise FileReadError("无法读取文件内容，未生成验证凭证。") from exc
        credential = build_credential(
            file_name=sanitize_file_name(source.name),
            file_size=size,
            file_sha256=digest,
            signer=signer,
            created_at=created_at,
        )
        try:
            output_target = Path(output_path).expanduser().resolve()
        except (OSError, RuntimeError) as exc:
            raise CredentialValidationError("凭证输出路径无效。") from exc
        if output_target == source:
            raise CredentialValidationError("凭证输出路径不能与待验证源文件相同。")
        target = write_credential_file(
            output_target,
            credential,
            overwrite=overwrite,
        )
        return CredentialIssueResult(
            credential=credential,
            path=target,
            source_path=source,
            source_size=size,
            source_sha256=digest,
        )

    def verify_file(
        self,
        credential_path: str | Path,
        file_path: str | Path,
        trusted_public_key_path: str | Path,
    ) -> CredentialVerificationResult:
        credential = read_credential_file(credential_path)
        trusted_path = Path(trusted_public_key_path).expanduser().resolve()
        trusted_key_id, trusted_pem = read_public_key_file(trusted_path)
        verify_credential_signature(credential, trusted_pem)
        target = Path(file_path).expanduser()
        try:
            target = target.resolve(strict=False)
        except (OSError, RuntimeError) as exc:
            raise CredentialValidationError("待验证文件路径无效。") from exc
        if not target.is_file():
            return CredentialVerificationResult(
                credential=credential,
                file_path=target,
                trusted_public_key_path=trusted_path,
                trusted_public_key_id=trusted_key_id,
                file_exists=False,
                actual_size=None,
                actual_sha256="",
                size_matches=False,
                sha256_matches=False,
            )
        try:
            actual_size = target.stat().st_size
            actual_sha256 = sha256_file(target)
        except OSError as exc:
            raise FileReadError("无法读取待验证文件。") from exc
        return CredentialVerificationResult(
            credential=credential,
            file_path=target,
            trusted_public_key_path=trusted_path,
            trusted_public_key_id=trusted_key_id,
            file_exists=True,
            actual_size=actual_size,
            actual_sha256=actual_sha256,
            size_matches=actual_size == credential.file_size,
            sha256_matches=actual_sha256 == credential.file_sha256,
        )


__all__ = [
    "CredentialIssueResult",
    "CredentialVerificationResult",
    "CredentialService",
]
