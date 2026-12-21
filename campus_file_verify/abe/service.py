"""面向用例的 ABE 发布、列表和解密核心操作。

本模块的纯函数只处理密码与文件格式，不读写数据库；``AbeService``
会在这些函数之上补充 AA 状态、密钥文件、审计和发送者模式支持。
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from .. import receipts as receipts_module
from ..crypto import sha256_bytes
from ..errors import (
    ReceiptConflictError,
    ReceiptError,
    ReceiptPackageError,
    ReceiptSignatureError,
    ReceiptTrustError,
    ReceiptValidationError,
)
from ..fileops import atomic_copy_file, atomic_output
from ..path_safety import PathPolicyError, is_within
from ..signing import Signer
from ..timeutil import format_timestamp
from . import envelope, hybrid, kpabe, package_signature
from .directories import DistributionConfig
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
    ABEPackageSignatureError,
    ABEServiceError,
    ABEStoreError,
    ABEValidationError,
    PolicyNotSatisfiedError,
    UntrustedSignerError,
)
from .kpabe import PublicKey
from .pairing import RandomBelow, random_gt
from .schema import AttributeSchema, SenderCondition
from .store import (
    RESULT_FAILURE,
    RESULT_PARAMETER_ERROR,
    RESULT_SUCCESS,
    AbeStore,
    PackageReceiptRecord,
    TrustedSignerRecord,
)
from .trust import register_trusted_public_key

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
    envelope_version: int = 1


@dataclass(frozen=True, slots=True)
class DistributionListing:
    packages: tuple[PackageInfo, ...]
    skipped_count: int = 0
    audit_saved: bool = True
    audit_error: str = ""


@dataclass(frozen=True, slots=True)
class PackageImportResult:
    package: PackageInfo
    audit_saved: bool = True
    audit_error: str = ""


@dataclass(frozen=True, slots=True)
class PackageExportResult:
    path: Path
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
    original_file_name: str = ""
    file_sha256: str = ""
    envelope_version: int = 1
    signer_key_id: str = ""
    source_registration_id: int | None = None
    audit_saved: bool = True
    audit_error: str = ""
    history_saved: bool = True
    history_error: str = ""


@dataclass(frozen=True, slots=True)
class DecryptResult:
    output_path: Path
    file_name: str
    original_size: int
    sha256: str
    package_id: str
    schema_version: int
    params_id: str
    envelope_version: int = 1
    public_file_name: str = ""
    signature_status: str = "unsigned"
    signer_key_id: str = ""
    signer_public_key_pem: str = ""
    audit_saved: bool = True
    audit_error: str = ""
    history_saved: bool = True
    history_error: str = ""


@dataclass(frozen=True, slots=True)
class ReceiptIssueResult:
    receipt: receipts_module.Receipt
    path: Path
    audit_saved: bool = True
    audit_error: str = ""


@dataclass(frozen=True, slots=True)
class ReceiptImportResult:
    receipt: receipts_module.Receipt
    record: PackageReceiptRecord
    duplicate: bool = False
    package_metadata_checked: bool = False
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
        envelope_version=header.version,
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
    """同目录临时文件 + fsync + 原子无覆盖提交，确保导入/导出不产生半包。"""
    if target.exists() and not overwrite:
        raise ABEFileError("目标密文包已存在，拒绝覆盖。")
    if not target.parent.is_dir():
        raise ABEFileError("目标目录不存在。")
    try:
        return atomic_copy_file(source, target, overwrite=overwrite)
    except FileExistsError as exc:
        raise ABEFileError("目标密文包已存在，拒绝覆盖。") from exc
    except OSError as exc:
        raise ABEFileError("写入密文包失败，请检查目录权限和磁盘空间。") from exc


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
    signer: Signer | None = None,
    public_display_name: str | None = None,
) -> PublishResult:
    """把本地文件按发送条件加密为原子发布的 ``.cfvabe`` 密文包。

    提供 ``signer`` 时生成 v2 发送者签名包：清单带 RSA-PSS-SHA256 签名，并
    绑定公开头摘要、ABE 密文摘要、参数/字典标识与文件清单；未提供时保持
    旧版 v1 未签名行为，供既有调用和兼容性测试使用。
    """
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
    if public_display_name is not None:
        if signer is None:
            raise ABEValidationError("只有 v2 签名包支持自定义公开显示名。")
        requested_name = str(public_display_name).strip()
        public_file_name = (
            hybrid.sanitize_file_name(requested_name)
            if requested_name
            else file_name
        )
    else:
        public_file_name = file_name

    _emit(progress, "正在计算文件摘要", 0, 1)
    try:
        original_size = hybrid.file_size(source)
        plan = hybrid.plan_file(original_size)
        file_digest = hybrid.file_sha256(source)
    except OSError as exc:
        raise ABEFileError("无法读取待发布文件。") from exc
    _emit(progress, "正在计算文件摘要", 1, 1)

    timestamp = created_at or format_timestamp()
    base_manifest = hybrid.build_manifest(
        file_name=file_name,
        original_size=original_size,
        file_sha256_hex=file_digest,
        plan=plan,
        created_at=timestamp,
    )
    if signer is not None:
        manifest = package_signature.build_signed_manifest_skeleton(
            base_manifest,
            schema_sha256=sha256_bytes(schema.to_json_bytes()),
            signer=signer,
        )
    else:
        manifest = base_manifest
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
        file_name=public_file_name,
        required_attribute_names=selection.restricted_names,
        abe_ciphertext=abe_range,
        encrypted_manifest=manifest_range,
        file_chunks=file_range,
        version=(envelope.SIGNED_ENVELOPE_VERSION if signer is not None else 1),
    )
    header_digest = envelope.compute_header_digest(header.to_bytes())
    if signer is not None:
        manifest = package_signature.finalize_signed_manifest(
            manifest,
            signer=signer,
            header=header,
            header_digest=header_digest,
            abe_ciphertext_sha256=sha256_bytes(abe_bytes),
        )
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
        original_file_name=file_name,
        file_sha256=file_digest,
        envelope_version=header.version,
        signer_key_id=(signer.key_id if signer is not None else ""),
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
    forbidden_output_dirs: Iterable[str | Path] = (),
    trusted_signer_ids: Iterable[str] = (),
    revoked_signer_ids: Iterable[str] = (),
    allow_untrusted_signer: bool = False,
    require_signed: bool = False,
) -> DecryptResult:
    """解密密文包，验证完整后才写入用户选择的新文件。

    解密失败统一使用不泄露策略值的错误文本；参数/版本不匹配与输出文件
    冲突除外，前者帮助用户更新密钥，后者是本地文件系统提示。明文写入
    临时 staging 文件，完整认证并刷盘后才原子发布到最终输出路径；默认
    拒绝覆盖已有文件。调用方可用 ``forbidden_output_dirs`` 禁止把明文写入
    公开分发目录或本地私钥/AA 数据目录。
    """
    if not isinstance(recipient_key, RecipientKey):
        raise ABEValidationError("接收者密钥类型错误。")
    package = _require_file(package_path, "密文包")
    output = _prepare_output_path(output_path)
    for directory in forbidden_output_dirs:
        try:
            if is_within(output, directory):
                raise ABEFileError(
                    "不支持把解密明文写入分发目录、ABE 数据目录或签名私钥目录；"
                    "请选择本地受保护的其他位置。"
                )
        except PathPolicyError as exc:
            raise ABEFileError(f"无法验证输出位置安全性：{exc}") from exc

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

    trusted_ids = {item for item in trusted_signer_ids if isinstance(item, str)}
    revoked_ids = {item for item in revoked_signer_ids if isinstance(item, str)}
    signature_status = "unsigned"
    signer_key_id = ""
    signer_public_key_pem = ""
    if header.version == 1:
        if manifest.get("version") != hybrid.MANIFEST_FORMAT_VERSION:
            raise _decrypt_failure("integrity")
        if manifest.get("file_name") != header.file_name:
            raise _decrypt_failure("integrity")
        if require_signed:
            raise ABEDecryptError(
                "当前为严格签名模式，该密文包是未签名的旧版 v1 格式，拒绝解密。",
                category="unsigned_package",
            )
    elif header.version == 2:
        try:
            signer = package_signature.verify_package_signature(
                manifest,
                header=header,
                header_digest=parsed.header_digest,
                abe_ciphertext_sha256=sha256_bytes(abe_bytes),
            )
        except (ABEPackageSignatureError, ABEValidationError, ABEHybridError) as exc:
            raise ABEDecryptError(
                "密文包发送者签名验证失败，拒绝解密。",
                category="signature_invalid",
            ) from exc
        signer_key_id = signer.key_id
        signer_public_key_pem = signer.public_key_pem
        if signer_key_id in revoked_ids:
            raise ABEDecryptError(
                "密文包发送者公钥已被本地撤销信任，拒绝解密。",
                category="signer_revoked",
            )
        if signer_key_id in trusted_ids:
            signature_status = "trusted"
        elif allow_untrusted_signer:
            if require_signed:
                raise ABEDecryptError(
                    "严格签名模式已开启：发送者公钥未登记为可信联系人，"
                    "不允许以“未曾信任”状态继续解密。",
                    category="signer_untrusted",
                )
            signature_status = "untrusted"
        else:
            raise UntrustedSignerError(signer_key_id, signer_public_key_pem)
    else:  # pragma: no cover - 公开头构造已限制版本
        raise _decrypt_failure("invalid_package")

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

    # 第二遍：第一遍验证通过后才写入同目录 staging 临时文件；只有完整解密、
    # fsync 和最终 no-clobber 提交都成功，用户目标路径才出现完整明文。
    try:
        with package.open("rb") as source_stream, atomic_output(
            output, overwrite=False
        ) as sink:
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
        raise _decrypt_failure("integrity")
    except OSError as exc:
        raise ABEFileError("保存解密文件失败，请检查输出目录权限和磁盘空间。") from exc

    return DecryptResult(
        output_path=output,
        file_name=manifest["file_name"],
        original_size=manifest["original_size"],
        sha256=manifest["sha256"],
        package_id=header.package_id,
        schema_version=header.schema_version,
        params_id=header.params_id,
        envelope_version=header.version,
        public_file_name=header.file_name,
        signature_status=signature_status,
        signer_key_id=signer_key_id,
        signer_public_key_pem=signer_public_key_pem,
    )


class AbeService:
    """带本地状态库和审计的 ABE 业务门面，供 CLI/UI 调用。"""

    def __init__(
        self,
        paths: Any,
        store: AbeStore,
        authority: AbeAuthority,
        *,
        signer_provider: Callable[[], Signer] | None = None,
    ) -> None:
        self.paths = paths
        self.store = store
        self.authority = authority
        self.signer_provider = signer_provider
        self.directories = DistributionConfig(paths, store)

    def public_context(self) -> AbePublicContext:
        return self.authority.load_public_context()

    def get_distribution_directory(self) -> Path:
        try:
            return self.directories.effective_directory()
        except PathPolicyError as exc:
            raise ABEFileError(str(exc)) from exc

    def set_distribution_directory(self, directory: str | Path) -> Path:
        target = _require_directory(directory, "分发目录")
        try:
            return self.directories.validate_for_setting(target)
        except PathPolicyError as exc:
            raise ABEFileError(str(exc)) from exc

    def import_trusted_public_key(
        self,
        public_key_path: str | Path,
        *,
        role: str,
        label: str = "",
    ) -> TrustedSignerRecord:
        """导入经用户显式核对的 AA、发送者或接收者签收公钥。"""
        record = register_trusted_public_key(
            self.store,
            role=role,
            path=public_key_path,
            label=label,
        )
        self._audit_success("trust_import")
        return record

    def list_trusted_public_keys(
        self, *, role: str | None = None
    ) -> tuple[TrustedSignerRecord, ...]:
        return self.store.list_trusted_signers(role=role)

    def revoke_trusted_public_key(self, key_id: str, *, role: str) -> None:
        self.store.set_trusted_signer_status(key_id, role=role, status="revoked")
        self._audit_success("trust_import")

    def _distribution_directory(
        self, supplied: str | Path | None = None
    ) -> Path:
        try:
            return self.directories.effective_directory(supplied)
        except PathPolicyError as exc:
            raise ABEFileError(str(exc)) from exc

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

    def _record_history(
        self,
        *,
        direction: str,
        package_id: str,
        state: str,
        registration_id: int | None = None,
        error_category: str = "",
        sender_key_id: str = "",
        file_sha256: str = "",
    ) -> tuple[bool, str]:
        try:
            self.store.add_distribution_history(
                direction=direction,
                package_id=package_id,
                state=state,
                registration_id=registration_id,
                error_category=error_category,
                sender_key_id=sender_key_id,
                file_sha256=file_sha256,
            )
            return True, ""
        except ABEStoreError as exc:
            return False, str(exc)

    def require_signed_packages(self) -> bool:
        """是否启用严格签名模式（拒绝旧版未签名包与未信任签名者）。"""
        return self.store.get_setting("require_signed_packages") == "1"

    def set_require_signed_packages(self, required: bool) -> tuple[bool, str]:
        self.store.set_setting(
            "require_signed_packages",
            "1" if required else "0",
        )
        return self._audit_success("settings")

    def record_received_registration(
        self,
        package_id: str,
        registration_id: int,
    ) -> tuple[bool, str]:
        """登记成功后追加本地收件历史；返回日志保存状态供界面独立提示。"""
        return self._record_history(
            direction="receive",
            package_id=package_id,
            state="registered",
            registration_id=registration_id,
        )

    def _receipt_signer(self) -> Signer:
        if self.signer_provider is None:
            raise ReceiptSignatureError(
                "当前数据目录未接入本地签名身份，无法生成签收回执。"
            )
        try:
            return self.signer_provider()
        except Exception as exc:
            raise ReceiptSignatureError(
                f"当前数据目录的签名密钥不可用，无法生成签收回执：{exc}"
            ) from exc

    def issue_receipt_file(
        self,
        decrypted_result: DecryptResult,
        output_path: str | Path,
        *,
        overwrite: bool = False,
        declared_at: str | None = None,
    ) -> ReceiptIssueResult:
        """由接收者主动生成签收回执文件。

        仅接受已经成功解密并带有 v2 发送者签名的结果；回执不会自动发送，
        也不自动公开接收者身份，只包含接收者签收公钥指纹。
        """
        package_id = (
            decrypted_result.package_id
            if isinstance(decrypted_result, DecryptResult)
            else ""
        )
        try:
            if not isinstance(decrypted_result, DecryptResult):
                raise ReceiptValidationError("签收回执只能由成功的解密结果生成。")
            if decrypted_result.envelope_version != 2:
                raise ReceiptValidationError(
                    "旧版未签名密文包没有发送者公钥指纹，不能生成 v1 签收回执。"
                )
            if (
                decrypted_result.signature_status not in {"trusted", "untrusted"}
                or not decrypted_result.signer_key_id
            ):
                raise ReceiptValidationError(
                    "当前解密结果缺少可用的发送者签名身份，不能生成签收回执。"
                )
            signer = self._receipt_signer()
            receipt = receipts_module.build_receipt(
                package_id=decrypted_result.package_id,
                file_sha256=decrypted_result.sha256,
                sender_key_id=decrypted_result.signer_key_id,
                recipient_signer=signer,
                declared_at=declared_at,
            )
            path = receipts_module.write_receipt_file(
                output_path,
                receipt,
                overwrite=overwrite,
            )
        except Exception as exc:
            self._audit_exception(
                "receipt_issue",
                package_id,
                exc,
                operation="receipt_issue",
            )
            raise
        audit_saved, audit_error = self._audit_success(
            "receipt_issue",
            receipt.package_id,
        )
        return ReceiptIssueResult(
            receipt=receipt,
            path=path,
            audit_saved=audit_saved,
            audit_error=audit_error,
        )

    def import_receipt(self, receipt_path: str | Path) -> ReceiptImportResult:
        """验证并保存接收者回执；重复导入相同回执不重复写入。"""
        receipt: receipts_module.Receipt | None = None
        try:
            receipt = receipts_module.read_receipt_file(receipt_path)
            trusted = self.store.get_trusted_signer(
                receipt.recipient_key_id, role="recipient"
            )
            if trusted is None:
                raise ReceiptTrustError(
                    "回执的接收者签收公钥未登记为本地可信公钥，"
                    "拒绝把回执视为已认证签收。"
                )
            if trusted.status != "trusted":
                raise ReceiptTrustError(
                    "回执的接收者签收公钥已被撤销，拒绝导入。",
                    category="receipt_revoked",
                )
            try:
                receipts_module.verify_receipt_signature(
                    receipt, trusted.public_key_pem
                )
            except ReceiptSignatureError:
                raise
            except Exception as exc:
                raise ReceiptSignatureError(
                    "接收者签收回执签名验证失败。"
                ) from exc
            history = self.store.find_latest_outbound_history(receipt.package_id)
            if history is None:
                raise ReceiptPackageError(
                    "本机没有该回执所引用密文包的发件记录，不能确认它对应本机发送的包。"
                )
            sender_checked = False
            digest_checked = False
            if history.sender_key_id:
                if history.sender_key_id != receipt.sender_key_id:
                    raise ReceiptPackageError(
                        "回执中的发送者公钥指纹与本机发件记录不一致。"
                    )
                sender_checked = True
            if history.file_sha256:
                if history.file_sha256 != receipt.file_sha256:
                    raise ReceiptPackageError(
                        "回执中的原文件摘要与本机发件记录不一致。"
                    )
                digest_checked = True
            package_metadata_checked = sender_checked and digest_checked
            receipt_json = receipts_module.receipt_to_bytes(receipt).decode("utf-8")
            receipt_sha = receipts_module.receipt_sha256(receipt)
            existing = self.store.get_package_receipt(receipt.receipt_id)
            if existing is not None:
                if existing.receipt_sha256 != receipt_sha:
                    raise ReceiptConflictError(
                        "同一回执编号已经存在但内容不同，拒绝覆盖本地签收记录。"
                    )
                audit_saved, audit_error = self._audit_success(
                    "receipt_import",
                    receipt.package_id,
                )
                return ReceiptImportResult(
                    receipt=receipt,
                    record=existing,
                    duplicate=True,
                    package_metadata_checked=package_metadata_checked,
                    audit_saved=audit_saved,
                    audit_error=audit_error,
                )
            record = self.store.add_package_receipt(
                receipt_id=receipt.receipt_id,
                package_id=receipt.package_id,
                file_sha256=receipt.file_sha256,
                sender_key_id=receipt.sender_key_id,
                recipient_key_id=receipt.recipient_key_id,
                result=receipt.result,
                declared_at=receipt.declared_at,
                receipt_sha256=receipt_sha,
                signature_algorithm=receipt.signature.algorithm,
                signature=receipt.signature.value,
                receipt_json=receipt_json,
            )
        except Exception as exc:
            self._audit_exception(
                "receipt_import",
                receipt.package_id if receipt is not None else "",
                exc,
                operation="receipt_import",
            )
            raise
        audit_saved, audit_error = self._audit_success(
            "receipt_import",
            receipt.package_id,
        )
        return ReceiptImportResult(
            receipt=receipt,
            record=record,
            duplicate=False,
            package_metadata_checked=package_metadata_checked,
            audit_saved=audit_saved,
            audit_error=audit_error,
        )

    def list_receipts(
        self,
        *,
        package_id: str | None = None,
        limit: int = 200,
    ) -> tuple[PackageReceiptRecord, ...]:
        return self.store.list_package_receipts(
            package_id=package_id,
            limit=limit,
        )

    def list_distribution_history(
        self,
        *,
        direction: str | None = None,
        limit: int = 200,
    ):
        return self.store.list_distribution_history(
            direction=direction,
            limit=limit,
        )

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
        source_registration_id: int | None = None,
        public_display_name: str | None = None,
    ) -> PublishResult:
        if source_registration_id is not None and (
            not isinstance(source_registration_id, int)
            or isinstance(source_registration_id, bool)
            or source_registration_id < 1
        ):
            raise ABEServiceError("来源登记编号必须是正整数或为空。")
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
            signer = (
                self.signer_provider() if self.signer_provider is not None else None
            )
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
                signer=signer,
                public_display_name=public_display_name,
            )
        except Exception as exc:
            self._audit_exception(
                "publish",
                package_hex,
                exc,
                operation="publish",
            )
            raise
        history_saved, history_error = self._record_history(
            direction="send",
            package_id=result.package_id,
            state="published",
            registration_id=source_registration_id,
            sender_key_id=result.signer_key_id,
            file_sha256=result.file_sha256,
        )
        audit_saved, audit_error = self._audit_success("publish", result.package_id)
        return replace(
            result,
            source_registration_id=source_registration_id,
            audit_saved=audit_saved,
            audit_error=audit_error,
            history_saved=history_saved,
            history_error=history_error,
        )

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
    ) -> PackageImportResult:
        try:
            distribution = self._distribution_directory(distribution_dir)
            package = import_package_file(
                source_path,
                distribution,
                overwrite=overwrite,
            )
        except Exception as exc:
            self._audit_exception(
                "package_import",
                self._peek_package_id(source_path),
                exc,
                operation="package_import",
            )
            raise
        audit_saved, audit_error = self._audit_success(
            "package_import",
            package.package_id,
        )
        return PackageImportResult(
            package=package,
            audit_saved=audit_saved,
            audit_error=audit_error,
        )

    def export_package(
        self,
        package_path: str | Path,
        destination_path: str | Path,
        *,
        overwrite: bool = False,
    ) -> PackageExportResult:
        package_id = self._peek_package_id(package_path)
        try:
            path = export_package_file(
                package_path,
                destination_path,
                overwrite=overwrite,
            )
        except Exception as exc:
            self._audit_exception(
                "package_export",
                package_id,
                exc,
                operation="package_export",
            )
            raise
        audit_saved, audit_error = self._audit_success(
            "package_export",
            package_id,
        )
        return PackageExportResult(
            path=path,
            audit_saved=audit_saved,
            audit_error=audit_error,
        )

    def decrypt(
        self,
        package_path: str | Path,
        recipient_key: RecipientKey,
        output_path: str | Path,
        *,
        progress: ProgressCallback | None = None,
        allow_untrusted_signer: bool = False,
        require_signed: bool | None = None,
    ) -> DecryptResult:
        try:
            if require_signed is None:
                require_signed = self.require_signed_packages()
            distribution = self._distribution_directory()
            signer_records = self.store.list_trusted_signers(role="sender")
            trusted_ids = {
                record.key_id
                for record in signer_records
                if record.status == "trusted"
            }
            revoked_ids = {
                record.key_id
                for record in signer_records
                if record.status == "revoked"
            }
            result = decrypt_package(
                package_path,
                recipient_key,
                output_path,
                progress=progress,
                forbidden_output_dirs=(
                    distribution,
                    self.paths.abe_data_dir,
                    self.paths.keys_dir,
                ),
                trusted_signer_ids=trusted_ids,
                revoked_signer_ids=revoked_ids,
                allow_untrusted_signer=allow_untrusted_signer,
                require_signed=require_signed,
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
        history_saved, history_error = self._record_history(
            direction="receive",
            package_id=result.package_id,
            state="decrypted",
        )
        audit_saved, audit_error = self._audit_success("decrypt", result.package_id)
        return replace(
            result,
            audit_saved=audit_saved,
            audit_error=audit_error,
            history_saved=history_saved,
            history_error=history_error,
        )


def _classify_error(exc: Exception, *, operation: str) -> tuple[str, str]:
    if isinstance(exc, ABEDecryptError):
        category = exc.category if exc.category else "unknown"
        result_category = (
            RESULT_PARAMETER_ERROR
            if category == "parameter_mismatch"
            else RESULT_FAILURE
        )
        return result_category, category
    if isinstance(exc, ReceiptTrustError):
        return RESULT_FAILURE, exc.category
    if isinstance(exc, ReceiptPackageError):
        return RESULT_FAILURE, "receipt_package_mismatch"
    if isinstance(exc, ReceiptConflictError):
        return RESULT_FAILURE, "receipt_conflict"
    if isinstance(exc, ReceiptValidationError):
        return RESULT_PARAMETER_ERROR, "receipt_invalid"
    if isinstance(exc, ReceiptSignatureError):
        return RESULT_FAILURE, "receipt_invalid"
    if isinstance(exc, ReceiptError):
        return RESULT_FAILURE, "receipt_invalid"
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
    "PackageImportResult",
    "PackageExportResult",
    "PublishResult",
    "DecryptResult",
    "ReceiptIssueResult",
    "ReceiptImportResult",
    "package_info_from_header",
    "scan_distribution",
    "import_package_file",
    "export_package_file",
    "publish_package",
    "decrypt_package",
    "AbeService",
]
