"""路径隔离策略（防分发目录覆盖本地私钥/AA 数据/备份）。

所有路径先解析符号链接/Windows junction，再按平台规范化成可比较形式。
Windows 路径比较不区分大小写；无法解析的路径直接拒绝，避免在判断不确定时
继续打开或写入敏感目录。
"""

from __future__ import annotations

import json
import os
from collections.abc import Iterable
from pathlib import Path

from .config import AppPaths


class PathPolicyError(ValueError):
    """路径隔离策略拒绝。"""


def canonical_path(path: str | Path, *, label: str = "路径") -> Path:
    """解析 HOME、相对路径、符号链接和 junction；失败即拒绝。"""
    try:
        return Path(path).expanduser().resolve(strict=False)
    except (OSError, RuntimeError) as exc:
        raise PathPolicyError(f"无法可靠解析{label}，已拒绝继续。") from exc


def _compare_key(path: Path) -> str:
    return os.path.normcase(str(path))


def is_within(path: str | Path, directory: str | Path) -> bool:
    """判断 path 是否等于或位于 directory 内。"""
    candidate = canonical_path(path)
    root = canonical_path(directory)
    try:
        Path(_compare_key(candidate)).relative_to(Path(_compare_key(root)))
    except ValueError:
        return False
    return True


def paths_overlap(first: str | Path, second: str | Path) -> bool:
    """两个目录/文件路径相等或存在包含关系。"""
    return is_within(first, second) or is_within(second, first)


def protected_local_paths(paths: AppPaths) -> tuple[Path, ...]:
    """分发目录不得接触的本地数据位置。

    不把 ``data_dir`` 整体列为保护区，因为默认的 ``data/distribution``
    与 ``data/abe``、``data/keys`` 是互不重叠的兄弟目录，这是明确允许的。
    但 ``data`` 整体作为分发目录会因为包含 ``keys_dir`` 和 ``app.db`` 被拒绝。
    """
    return tuple(
        canonical_path(item)
        for item in (
            paths.abe_data_dir,
            paths.keys_dir,
            paths.db_path,
            paths.snapshots_dir,
            paths.tmp_dir,
        )
    )


def _sensitive_markers() -> tuple[Path, ...]:
    return (
        Path("app.db"),
        Path("abe.sqlite"),
        Path("msk.enc"),
        Path("signing-vault.json"),
        Path("aa-signing.vault.json"),
    )


def _directory_contains_sensitive_marker(candidate: Path) -> bool:
    if not candidate.is_dir():
        return False
    for marker in _sensitive_markers():
        if (candidate / marker).exists():
            return True
    try:
        entries = list(candidate.iterdir())
    except OSError as exc:
        raise PathPolicyError("无法读取目标目录，安全起见拒绝使用。") from exc
    for entry in entries:
        if entry.is_file() and entry.suffix.lower() in {".cfvakey", ".pem"}:
            # 分发目录中不应出现接收者密钥或未加密/加密的 RSA PEM。
            return True
    return False


def validate_distribution_directory(
    paths: AppPaths,
    candidate: str | Path,
    *,
    extra_protected: Iterable[str | Path] = (),
    require_exists: bool = False,
) -> Path:
    """验证分发目录与本地数据/签名密钥/备份位置互不重叠。"""
    resolved = canonical_path(candidate, label="分发目录")
    if require_exists:
        if not resolved.exists():
            raise PathPolicyError("分发目录不存在。")
        if not resolved.is_dir():
            raise PathPolicyError("分发目录不是文件夹。")
    protected = list(protected_local_paths(paths)) + [
        canonical_path(item) for item in extra_protected
    ]
    for item in protected:
        if paths_overlap(resolved, item):
            raise PathPolicyError(
                "分发目录不能与 ABE 数据目录、签名私钥目录、数据库或备份目录重叠；"
                "请选择独立的外部共享目录。"
            )
    # 常见的误解是把整个本地数据目录或 AA 备份目录直接选为分发目录。
    # 即使它不在本机已知受保护路径中，也根据文件标记拒绝。
    if _directory_contains_sensitive_marker(resolved):
        raise PathPolicyError(
            "分发目录中包含密钥/数据库类文件，拒绝作为公开分发目录使用。"
        )
    return resolved


def validate_backup_destination(
    paths: AppPaths,
    candidate: str | Path,
    *,
    effective_distribution: str | Path,
    extra_protected: Iterable[str | Path] = (),
) -> Path:
    """验证备份目标不与 AA 数据/签名密钥/数据库/有效分发目录重叠。"""
    resolved = canonical_path(candidate, label="备份目录")
    protected = list(protected_local_paths(paths)) + [
        canonical_path(item) for item in extra_protected
    ]
    for item in protected:
        if paths_overlap(resolved, item):
            raise PathPolicyError(
                "备份目录不能与 ABE 数据目录、签名私钥目录、数据库或分发目录重叠。"
            )
    if paths_overlap(resolved, effective_distribution):
        raise PathPolicyError("备份目录不能与有效分发目录相互包含或相同。")
    return resolved


def encode_path_list(paths: Iterable[str | Path]) -> str:
    return json.dumps(
        [str(canonical_path(item)) for item in paths],
        ensure_ascii=False,
        separators=(",", ":"),
    )


def decode_path_list(raw: str | None) -> tuple[Path, ...]:
    if not raw:
        return ()
    try:
        values = json.loads(raw)
    except (TypeError, json.JSONDecodeError) as exc:
        raise PathPolicyError("已保存的备份目录列表格式不合法。") from exc
    if not isinstance(values, list) or any(not isinstance(item, str) for item in values):
        raise PathPolicyError("已保存的备份目录列表格式不合法。")
    return tuple(canonical_path(item, label="已保存的备份目录") for item in values)


__all__ = [
    "PathPolicyError",
    "canonical_path",
    "is_within",
    "paths_overlap",
    "protected_local_paths",
    "validate_distribution_directory",
    "validate_backup_destination",
    "encode_path_list",
    "decode_path_list",
]
