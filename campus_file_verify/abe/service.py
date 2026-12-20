"""面向用例的 ABE 发布、列表和解密核心操作。

本模块的纯函数只处理密码与文件格式，不读写数据库；``AbeService``
会在这些函数之上补充 AA 状态、密钥文件、审计和发送者模式支持。
"""

from __future__ import annotations

import os
import shutil
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from ..timeutil import format_timestamp
from . import envelope, hybrid, kpabe
from .adaptation import (
    RecipientKey,
    decrypt_recipient_blocks,
)
from .authority import AbeAuthority, AbePublicContext
from .errors import (
    ABEAuthorityError,
    ABEBackendError,
    ABEDecryptError,
    ABEError,
    ABEEnvelopeError,
    ABEFileError,
    ABEHybridError,
    ABEKeyFileError,
    ABEServiceError,
    ABEStoreError,
    ABEValidationError,
    PolicyNotSatisfiedError,
)
from .kpabe import PublicKey
from .pairing import RandomBelow, random_gt
from .schema import AttributeSchema, SenderCondition
from .store import (
    RESULT_FAILURE,
    RESULT_PARAMETER_ERROR,
    RESULT_SUCCESS,
    AbeStore,
)

ProgressCallback = Callable[[str, int, int], None]

_GENERIC_DECRYPT_MESSAGE = "无法解密，可能属性不满足或密文损坏。"


@dataclass(frozen=True, slots=True)
class PackageInfo:
    """公开列表中的一条有效密文包信息（只含公开字段和本地路径）。"""

    path: Path
    package_id: str
    file_name: str
    required_attribute_names: tuple[str, ...]
    schema_version: int
    params_id: str


@dataclass(frozen=True, slots=True)
class DistributionListing:
    packages: tuple[PackageInfo, ...]
    skipped_count: int = 0
    audit_saved: bool = True
    audit_error: str = ""


@dataclass(frozen=True, slots=True)
class PublishResult:
    package_path: Path
    package_id: str
    file_name: str
    required_attribute_names: tuple[str, ...]
    params_id: str
    schema_version: int
    audit_saved: bool = True
    audit_error: str = ""


@dataclass(frozen=True, slots=True)
class DecryptResult:
    output_path: Path
    file_name: str
    original_size: int
    sha256: str
    package_id: str
    schema_version: int
    params_id: str
    audit_saved: bool = True
    audit_error: str = ""


def _emit(progress: ProgressCallback | None, stage: str, done: int, total: int) -> None:
    if progress is not None:
        progress(stage, done, total)


def _require_file(path: str | Path, label: str) -> Path:
    raw = str(path).strip()
    if not raw:
        raise ABEFileError(f"{label}路径为空。")
    try:
        resolved = Path(raw).expanduser().resolve(strict=True)
    except FileNotFoundError as exc:
        raise ABEFileError(f"{label}不存在。") from exc
    except PermissionError as exc:
        raise ABEFileError(f"无法访问{label}，请检查权限。") from exc
    except OSError as exc:
        raise ABEFileError(f"无法访问{label}。") from exc
    if not resolved.is_file():
        raise ABEFileError(f"{label}不是文件。")
    return resolved


def _require_directory(path: str | Path, label: str) -> Path:
    raw = str(path).strip()
    if not raw:
        raise ABEFileError(f"{label}路径为空。")
    try:
        resolved = Path(raw).expanduser().resolve()
    except (OSError, RuntimeError) as exc:
        raise ABEFileError(f"{label}路径无效。") from exc
    if not resolved.exists():
        raise ABEFileError(f"{label}不存在。")
    if not resolved.is_dir():
        raise ABEFileError(f"{label}不是文件夹。")
    return resolved


def _validate_package_id(package_id: bytes | None) -> bytes:
    if package_id is None:
        return hybrid.new_package_id()
    if not isinstance(package_id, (bytes, bytearray)):
        raise ABEValidationError("包 ID 必须是 16 字节随机值。")
    raw = bytes(package_id)
    if len(raw) != hybrid.PACKAGE_ID_BYTES:
        raise ABEValidationError("包 ID 必须是 16 字节随机值。")
    return raw


def package_info_from_header(
    package_path: Path,
    header: envelope.EnvelopeHeader,
) -> PackageInfo:
    return PackageInfo(
        path=package_path,
        package_id=header.package_id,
        file_name=header.file_name,
        required_attribute_names=header.required_attribute_names,
        schema_version=header.schema_version,
        params_id=header.params_id,
    )


def scan_distribution(distribution_dir: str | Path) -> DistributionListing:
    """扫描分发目录，只返回结构合法的公开头；损坏/临时文件计入跳过数。"""
    directory = _require_directory(distribution_dir, "分发目录")
    try:
        paths = envelope.list_envelope_paths(directory)
    except OSError as exc:
        raise ABEFileError("无法读取分发目录。") from exc
    packages: list[PackageInfo] = []
    skipped = 0
    for path in paths:
        try:
            parsed = envelope.read_header(path)
        except (ABEEnvelopeError, ABEValidationError, OSError):
            skipped += 1
            continue
        packages.append(package_info_from_header(path, parsed.header))
    packages.sort(key=lambda item: (item.file_name, item.package_id))
    return DistributionListing(packages=tuple(packages), skipped_count=skipped)


def _copy_package_atomic(
    source: Path,
    target: Path,
    *,
    overwrite: bool,
) -> Path:
    """同目录临时文件 + fsync + os.replace，确保导入/导出不产生半包。"""
    if target.exists() and not overwrite:
        raise ABEFileError("目标密文包已存在，拒绝覆盖。")
    if not target.parent.is_dir():
        raise ABEFileError("目标目录不存在。")
    fd, temp_name = tempfile.mkstemp(
        dir=target.parent,
        prefix=f".{target.name}.",
        suffix=".tmp",
    )
    temp_path = Path(temp_name)
    try:
        with source.open("rb") as src_handle, os.fdopen(fd, "wb") as dst_handle:
            shutil.copyfileobj(src_handle, dst_handle, length=4 * 1024 * 1024)
            dst_handle.flush()
            os.fsync(dst_handle.fileno())
        if target.exists() and not overwrite:
            raise ABEFileError("目标密文包已存在，拒绝覆盖。")
        os.replace(temp_path, target)
    except ABEFileError:
        temp_path.unlink(missing_ok=True)
        raise
    except OSError as exc:
        temp_path.unlink(missing_ok=True)
        raise ABEFileError("写入密文包失败，请检查目录权限和磁盘空间。") from exc
    except BaseException:
        temp_path.unlink(missing_ok=True)
        raise
    return target


def import_package_file(
    source_path: str | Path,
    distribution_dir: str | Path,
    *,
    overwrite: bool = False,
) -> PackageInfo:
    """把一个已存在的密文包校验后导入分发目录。

    目标文件名由公开头 ``package_id`` 决定，避免使用任意路径或外部文件名；
    默认不覆盖同一包 ID 的现有文件。
    """
    source = _require_file(source_path, "待导入密文包")
    distribution = _require_directory(distribution_dir, "分发目录")
    parsed = envelope.read_header(source)
    target = distribution / (
        f"{parsed.header.package_id}{envelope.ENVELOPE_SUFFIX}"
    )
    if target.exists() and target.resolve() == source.resolve():
        return package_info_from_header(target, parsed.header)
    copied = _copy_package_atomic(source, target, overwrite=overwrite)
    return package_info_from_header(copied, parsed.header)


def export_package_file(
    package_path: str | Path,
    destination_path: str | Path,
    *,
    overwrite: bool = False,
) -> Path:
    """把密文包校验后导出到用户选择的目标文件。"""
    source = _require_file(package_path, "待导出密文包")
    envelope.read_header(source)
    if not str(destination_path).strip():
        raise ABEFileError("导出目标路径为空。")
    target = Path(destination_path).expanduser().resolve()
    if target.exists() and target.resolve() == source.resolve():
        return target
    copied = _copy_package_atomic(source, target, overwrite=overwrite)
    return copied


def publish_package(
    source_path: str | Path,
    public_key: PublicKey,
    schema: AttributeSchema,
    condition: SenderCondition,
    distribution_dir: str | Path,
    *,
    package_id: bytes | None = None,
    rng: RandomBelow | None = None,
    created_at: str | None = None,
    confirm_all_unrestricted: bool = False,
    progress: ProgressCallback | None = None,
) -> PublishResult:
    """把本地文件按发送条件加密为原子发布的 ``.cfvabe`` 密文包。"""
    if not isinstance(public_key, PublicKey):
        raise ABEValidationError("公钥类型错误。")
    if not isinstance(schema, AttributeSchema):
        raise ABEValidationError("属性字典类型错误。")
    if not isinstance(condition, SenderCondition):
        raise ABEValidationError("发送条件类型错误。")
    if condition.all_unrestricted and not confirm_all_unrestricted:
        raise ABEServiceError(
            "所有属性均为“不限”时，任何持有有效密钥的接收者都能解密；"
            "请确认后再发布。"
        )
    selection = condition.to_selection(schema)
    params_id = kpabe.public_key_fingerprint(public_key)

    source = _require_file(source_path, "待发布文件")
    distribution = _require_directory(distribution_dir, "分发目录")
    pid = _validate_package_id(package_id)
    target = distribution / f"{pid.hex()}{envelope.ENVELOPE_SUFFIX}"
    if target.exists():
        raise ABEFileError("同名密文包已存在，拒绝覆盖。")
    file_name = hybrid.sanitize_file_name(source.name)

    _emit(progress, "正在计算文件摘要", 0, 1)
    try:
        original_size = hybrid.file_size(source)
        plan = hybrid.plan_file(original_size)
        file_digest = hybrid.file_sha256(source)
    except OSError as exc:
        raise ABEFileError("无法读取待发布文件。") from exc
    _emit(progress, "正在计算文件摘要", 1, 1)

    timestamp = created_at or format_timestamp()
    manifest = hybrid.build_manifest(
        file_name=file_name,
        original_size=original_size,
        file_sha256_hex=file_digest,
        plan=plan,
        created_at=timestamp,
    )
    manifest_ciphertext_length = hybrid.manifest_ciphertext_length(manifest)

    message = random_gt(rng)
    ciphertext = kpabe.encrypt(
        public_key,
        selection.attributes,
        message,
        rng=rng,
    )
    abe_bytes = envelope.serialize_abe_ciphertext(ciphertext.blocks)
    file_key, manifest_key = hybrid.derive_hybrid_keys(message, pid)

    abe_range = envelope.SectionRange(offset=0, length=len(abe_bytes))
    manifest_range = envelope.SectionRange(
        offset=abe_range.length,
        length=manifest_ciphertext_length,
    )
    file_range = envelope.SectionRange(
        offset=manifest_range.offset + manifest_range.length,
        length=plan.ciphertext_size,
    )
    header = envelope.EnvelopeHeader(
        params_id=params_id,
        schema_version=schema.version,
        package_id=pid.hex(),
        file_name=file_name,
        required_attribute_names=selection.restricted_names,
        abe_ciphertext=abe_range,
        encrypted_manifest=manifest_range,
        file_chunks=file_range,
    )
    header_digest = envelope.compute_header_digest(header.to_bytes())
    manifest_ciphertext = hybrid.encrypt_manifest(
        manifest,
        manifest_key,
        pid,
        header_digest,
    )
    if len(manifest_ciphertext) != header.encrypted_manifest.length:  # pragma: no cover
        raise ABEHybridError("加密清单长度计算不一致。")

    def write_file_chunks(handle: Any) -> None:
        actual_digest = hybrid.encrypt_file_chunks(
            source,
            handle,
            file_key,
            pid,
            header_digest,
            plan,
            progress=lambda done, total: _emit(
                progress, "正在加密文件", done, total
            ),
        )
        if actual_digest != file_digest:
            raise ABEHybridError("发布过程中原文件内容发生变化。")

    try:
        written_path = envelope.write_envelope(
            target,
            header,
            abe_bytes,
            manifest_ciphertext,
            write_file_chunks,
        )
    except FileExistsError as exc:
        raise ABEFileError("同名密文包已存在，拒绝覆盖。") from exc
    except ABEEnvelopeError:
        raise
    except OSError as exc:
        raise ABEFileError("写入分发目录失败，请检查权限和磁盘空间。") from exc

    return PublishResult(
        package_path=written_path,
        package_id=header.package_id,
        file_name=header.file_name,
        required_attribute_names=header.required_attribute_names,
        params_id=header.params_id,
        schema_version=header.schema_version,
    )


def _decrypt_failure(category: str) -> ABEDecryptError:
    return ABEDecryptError(_GENERIC_DECRYPT_MESSAGE, category=category)


def _prepare_output_path(output_path: str | Path) -> Path:
    raw = str(output_path).strip()
    if not raw:
        raise ABEFileError("输出文件路径为空。")
    try:
        output = Path(raw).expanduser().resolve()
    except (OSError, RuntimeError) as exc:
        raise ABEFileError("输出文件路径无效。") from exc
    if output.exists():
        raise ABEFileError("输出文件已存在，为避免覆盖请另选保存位置。")
    if not output.parent.is_dir():
        raise ABEFileError("输出目录不存在。")
    return output


def decrypt_package(
    package_path: str | Path,
    recipient_key: RecipientKey,
    output_path: str | Path,
    *,
    progress: ProgressCallback | None = None,
) -> DecryptResult:
    """解密密文包，验证完整后才写入用户选择的新文件。

    解密失败统一使用不泄露策略值的错误文本；参数/版本不匹配与输出文件
    冲突除外，前者帮助用户更新密钥，后者是本地文件系统提示。
    """
    if not isinstance(recipient_key, RecipientKey):
        raise ABEValidationError("接收者密钥类型错误。")
    package = _require_file(package_path, "密文包")
    output = _prepare_output_path(output_path)

    try:
        parsed = envelope.read_header(package)
    except ABEEnvelopeError as exc:
        raise _decrypt_failure("invalid_package") from exc
    header = parsed.header
    if header.params_id != recipient_key.params_id:
        raise ABEDecryptError(
            "密文包与当前密钥的 ABE 参数不匹配，请使用对应的公钥参数/接收者密钥。",
            category="parameter_mismatch",
        )
    if header.schema_version != recipient_key.schema_version:
        raise ABEDecryptError(
            "密文包与当前密钥的属性字典版本不匹配，请使用兼容的密钥和属性字典。",
            category="parameter_mismatch",
        )
    package_id = header.package_id_bytes

    try:
        abe_bytes = envelope.read_section(package, parsed, "abe_ciphertext")
        manifest_ciphertext = envelope.read_section(
            package, parsed, "encrypted_manifest"
        )
        blocks = envelope.deserialize_abe_ciphertext(abe_bytes)
    except (ABEEnvelopeError, ABEValidationError) as exc:
        raise _decrypt_failure("invalid_ciphertext") from exc

    try:
        message = decrypt_recipient_blocks(
            recipient_key,
            header.required_attribute_names,
            blocks,
        )
    except (PolicyNotSatisfiedError, ABEValidationError, ABEHybridError) as exc:
        raise _decrypt_failure("policy_or_ciphertext") from exc
    except Exception as exc:
        raise _decrypt_failure("policy_or_ciphertext") from exc

    try:
        file_key, manifest_key = hybrid.derive_hybrid_keys(message, package_id)
        manifest = hybrid.decrypt_manifest(
            manifest_ciphertext,
            manifest_key,
            package_id,
            parsed.header_digest,
        )
        plan = hybrid.plan_from_manifest(manifest)
    except (ABEHybridError, ABEValidationError) as exc:
        raise _decrypt_failure("integrity") from exc
    if header.file_chunks.length != plan.ciphertext_size:
        raise _decrypt_failure("integrity")

    def verify_progress(done: int, total: int) -> None:
        _emit(progress, "正在验证密文完整性", done, total)

    def write_progress(done: int, total: int) -> None:
        _emit(progress, "正在保存解密文件", done, total)

    # 第一遍：完整认证和解压到内存摘要，不写任何明文。
    try:
        with package.open("rb") as source_stream:
            source_stream.seek(parsed.payload_offset + header.file_chunks.offset)
            hybrid.verify_file_chunks(
                source_stream,
                file_key,
                package_id,
                parsed.header_digest,
                plan,
                manifest["sha256"],
                progress=verify_progress,
            )
    except ABEFileError:
        raise
    except (ABEHybridError, ABEValidationError, OSError) as exc:
        raise _decrypt_failure("integrity") from exc

    # 第二遍：验证（到第一遍为止）已经通过，才在用户选定位置写出明文。
    created = False
    try:
        with package.open("rb") as source_stream, output.open("xb") as sink:
            created = True
            source_stream.seek(parsed.payload_offset + header.file_chunks.offset)
            hybrid.decrypt_file_chunks_to_stream(
                source_stream,
                file_key,
                package_id,
                parsed.header_digest,
                plan,
                manifest["sha256"],
                sink,
                progress=write_progress,
            )
    except FileExistsError as exc:
        raise ABEFileError("输出文件已存在，为避免覆盖请另选保存位置。") from exc
    except (ABEHybridError, ABEValidationError):
        if created:
            try:
                output.unlink(missing_ok=True)
            except OSError:
                pass
        raise _decrypt_failure("integrity")
    except OSError as exc:
        if created:
            try:
                output.unlink(missing_ok=True)
            except OSError:
                pass
        raise ABEFileError("保存解密文件失败，请检查输出目录权限和磁盘空间。") from exc

    return DecryptResult(
        output_path=output,
        file_name=manifest["file_name"],
        original_size=manifest["original_size"],
        sha256=manifest["sha256"],
        package_id=header.package_id,
        schema_version=header.schema_version,
        params_id=header.params_id,
    )


class AbeService:
    """带本地状态库和审计的 ABE 业务门面，供 CLI/UI 调用。"""

    def __init__(
        self,
        paths: Any,
        store: AbeStore,
        authority: AbeAuthority,
    ) -> None:
        self.paths = paths
        self.store = store
        self.authority = authority

    def public_context(self) -> AbePublicContext:
        return self.authority.load_public_context()

    def get_distribution_directory(self) -> Path:
        stored = self.store.get_setting("distribution_dir")
        if stored:
            return Path(stored)
        return self.paths.distribution_dir

    def set_distribution_directory(self, directory: str | Path) -> Path:
        target = _require_directory(directory, "分发目录")
        self.store.set_setting("distribution_dir", str(target))
        return target

    def _distribution_directory(self, supplied: str | Path | None) -> Path:
        if supplied is not None:
            return Path(supplied)
        return self.get_distribution_directory()

    def _audit_success(self, event_type: str, package_id: str = "") -> tuple[bool, str]:
        try:
            self.store.record_audit(
                event_type,
                RESULT_SUCCESS,
                package_id=package_id,
            )
            return True, ""
        except ABEStoreError as exc:
            return False, str(exc)

    def _audit_exception(
        self,
        event_type: str,
        package_id: str,
        exc: Exception,
        *,
        operation: str,
    ) -> None:
        result_category, error_category = _classify_error(exc, operation=operation)
        try:
            self.store.record_audit(
                event_type,
                result_category,
                package_id=package_id,
                error_category=error_category,
            )
        except ABEStoreError:
            return

    def _peek_package_id(self, package_path: str | Path) -> str:
        try:
            return envelope.read_header(package_path).header.package_id
        except Exception:
            return ""

    def publish(
        self,
        source_path: str | Path,
        condition: SenderCondition,
        *,
        distribution_dir: str | Path | None = None,
        package_id: bytes | None = None,
        rng: RandomBelow | None = None,
        created_at: str | None = None,
        confirm_all_unrestricted: bool = False,
        progress: ProgressCallback | None = None,
    ) -> PublishResult:
        try:
            pid = _validate_package_id(package_id)
        except Exception as exc:
            self._audit_exception(
                "publish", "", exc, operation="publish"
            )
            raise
        package_hex = pid.hex()
        try:
            context = self.authority.load_public_context()
            distribution = self._distribution_directory(distribution_dir)
            result = publish_package(
                source_path,
                context.public_key,
                context.schema,
                condition,
                distribution,
                package_id=pid,
                rng=rng,
                created_at=created_at,
                confirm_all_unrestricted=confirm_all_unrestricted,
                progress=progress,
            )
        except Exception as exc:
            self._audit_exception(
                "publish",
                package_hex,
                exc,
                operation="publish",
            )
            raise
        audit_saved, audit_error = self._audit_success("publish", result.package_id)
        return replace(result, audit_saved=audit_saved, audit_error=audit_error)

    def list_packages(
        self,
        distribution_dir: str | Path | None = None,
    ) -> DistributionListing:
        try:
            distribution = self._distribution_directory(distribution_dir)
            result = scan_distribution(distribution)
        except Exception as exc:
            self._audit_exception("list", "", exc, operation="list")
            raise
        audit_saved, audit_error = self._audit_success("list")
        return replace(result, audit_saved=audit_saved, audit_error=audit_error)

    def import_package(
        self,
        source_path: str | Path,
        distribution_dir: str | Path | None = None,
        *,
        overwrite: bool = False,
    ) -> PackageInfo:
        distribution = self._distribution_directory(distribution_dir)
        return import_package_file(
            source_path,
            distribution,
            overwrite=overwrite,
        )

    def export_package(
        self,
        package_path: str | Path,
        destination_path: str | Path,
        *,
        overwrite: bool = False,
    ) -> Path:
        return export_package_file(
            package_path,
            destination_path,
            overwrite=overwrite,
        )

    def decrypt(
        self,
        package_path: str | Path,
        recipient_key: RecipientKey,
        output_path: str | Path,
        *,
        progress: ProgressCallback | None = None,
    ) -> DecryptResult:
        try:
            result = decrypt_package(
                package_path,
                recipient_key,
                output_path,
                progress=progress,
            )
        except Exception as exc:
            package_id = self._peek_package_id(package_path)
            self._audit_exception(
                "decrypt",
                package_id,
                exc,
                operation="decrypt",
            )
            raise
        audit_saved, audit_error = self._audit_success("decrypt", result.package_id)
        return replace(result, audit_saved=audit_saved, audit_error=audit_error)


def _classify_error(exc: Exception, *, operation: str) -> tuple[str, str]:
    if isinstance(exc, ABEDecryptError):
        category = exc.category if exc.category else "unknown"
        result_category = (
            RESULT_PARAMETER_ERROR
            if category == "parameter_mismatch"
            else RESULT_FAILURE
        )
        return result_category, category
    if isinstance(exc, ABEAuthorityError):
        return RESULT_PARAMETER_ERROR, "invalid_input"
    if isinstance(exc, ABEServiceError):
        return RESULT_PARAMETER_ERROR, "invalid_input"
    if isinstance(exc, ABEKeyFileError):
        return RESULT_FAILURE, "key_file_error"
    if isinstance(exc, ABEEnvelopeError):
        return RESULT_FAILURE, "invalid_package"
    if isinstance(exc, ABEHybridError):
        return RESULT_FAILURE, "integrity"
    if isinstance(exc, ABEFileError):
        return RESULT_FAILURE, "io_error"
    if isinstance(exc, ABEStoreError):
        return RESULT_FAILURE, "io_error"
    if isinstance(exc, ABEBackendError):
        return RESULT_FAILURE, "service_error"
    if isinstance(exc, ABEValidationError):
        return RESULT_PARAMETER_ERROR, "invalid_input"
    if isinstance(exc, ABEError):
        return RESULT_FAILURE, "service_error"
    if isinstance(exc, OSError):
        return RESULT_FAILURE, "io_error"
    return RESULT_FAILURE, "unknown"


__all__ = [
    "ProgressCallback",
    "PackageInfo",
    "DistributionListing",
    "PublishResult",
    "DecryptResult",
    "package_info_from_header",
    "scan_distribution",
    "import_package_file",
    "export_package_file",
    "publish_package",
    "decrypt_package",
    "AbeService",
]
