"""ABE 备份目录的文件清单、范围预检和内容校验。

备份目录由固定的根文件、接收者密钥目录和可选清单组成。清单记录每个文件
的相对路径、大小与 SHA-256；恢复时先验证清单和文件内容，再进行目录切换。
旧版本备份没有清单，仍按已知固定文件集校验，但不会接受未知根文件或目录。
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..fileops import atomic_write_bytes

BACKUP_MANIFEST_NAME = "backup-manifest.json"
BACKUP_FORMAT = "cfv-abe-backup"
BACKUP_VERSION = 1
REQUIRED_ROOT_FILES = {"abe.sqlite", "schema.json", "pk.json", "msk.enc"}
OPTIONAL_ROOT_FILES = {
    "public-parameters.json",
    "aa-signing.pem",
    "aa-signing.pub.pem",
    "aa-signing.vault.json",
}
AA_ROOT_FILES = {
    "aa-signing.pem",
    "aa-signing.pub.pem",
    "aa-signing.vault.json",
}
KEYS_DIR_NAME = "keys"


class BackupValidationError(ValueError):
    """备份内容、范围或清单不合法。"""


@dataclass(frozen=True, slots=True)
class BackupSelection:
    files: dict[str, Path]
    directories: tuple[str, ...]


def _is_link(path: Path) -> bool:
    try:
        if path.is_symlink():
            return True
        is_junction = getattr(path, "is_junction", None)
        return bool(is_junction()) if callable(is_junction) else False
    except OSError:
        return True


def _validate_relative_name(name: str) -> str:
    if not isinstance(name, str) or not name or name in {".", ".."}:
        raise BackupValidationError("备份文件路径不合法。")
    if "\\" in name or name.startswith("/") or ":" in name:
        raise BackupValidationError("备份文件路径不合法。")
    parts = name.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        raise BackupValidationError("备份文件路径不合法。")
    return name


def scan_backup_root(
    root: str | Path,
    *,
    ignore_names: Iterable[str] = (),
) -> BackupSelection:
    """扫描备份根目录，拒绝未知文件、符号链接、junction 和嵌套密钥目录。"""
    base = Path(root)
    if not base.is_dir() or _is_link(base):
        raise BackupValidationError("备份/ABE 数据根目录不存在或是链接目录。")
    ignore = set(ignore_names)
    files: dict[str, Path] = {}
    directories: set[str] = set()
    try:
        entries = sorted(base.iterdir(), key=lambda item: item.name)
    except OSError as exc:
        raise BackupValidationError("无法读取备份根目录。") from exc
    for entry in entries:
        name = entry.name
        if name in ignore:
            if _is_link(entry) or not entry.is_file():
                raise BackupValidationError("忽略项不是普通文件。")
            continue
        if _is_link(entry):
            raise BackupValidationError("备份范围中不允许符号链接/junction。")
        if entry.is_dir():
            if name != KEYS_DIR_NAME:
                raise BackupValidationError("备份根目录包含未知子目录。")
            directories.add(KEYS_DIR_NAME)
            try:
                children = sorted(entry.iterdir(), key=lambda item: item.name)
            except OSError as exc:
                raise BackupValidationError("无法读取接收者密钥目录。") from exc
            for child in children:
                if _is_link(child) or not child.is_file():
                    raise BackupValidationError("接收者密钥目录只允许普通密钥文件。")
                if child.suffix != ".cfvakey":
                    raise BackupValidationError("接收者密钥目录包含未知文件。")
                files[f"{KEYS_DIR_NAME}/{child.name}"] = child
            continue
        if not entry.is_file():
            raise BackupValidationError("备份根目录包含不支持的文件类型。")
        if name not in REQUIRED_ROOT_FILES | OPTIONAL_ROOT_FILES:
            raise BackupValidationError("备份根目录包含未知文件。")
        files[name] = entry
    missing = REQUIRED_ROOT_FILES - set(files)
    if missing:
        raise BackupValidationError(
            "ABE 数据缺少备份必需文件：" + "、".join(sorted(missing))
        )
    aa_present = AA_ROOT_FILES & set(files)
    if aa_present and aa_present != AA_ROOT_FILES:
        raise BackupValidationError("AA 签名密钥文件不完整，拒绝备份或恢复。")
    if not aa_present and any(
        (base / name).exists() for name in AA_ROOT_FILES
    ):
        raise BackupValidationError("AA 签名密钥文件不完整，拒绝备份或恢复。")
    return BackupSelection(files=files, directories=tuple(sorted(directories)))


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    try:
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
    except OSError as exc:
        raise BackupValidationError("无法读取备份文件。") from exc
    return digest.hexdigest()


def build_backup_manifest(
    *,
    selection: BackupSelection,
    system: Mapping[str, Any],
    created_at: str,
) -> dict[str, Any]:
    files: list[dict[str, Any]] = []
    for relative in sorted(selection.files):
        path = selection.files[relative]
        try:
            size = path.stat().st_size
        except OSError as exc:
            raise BackupValidationError("无法读取备份文件大小。") from exc
        files.append(
            {
                "path": _validate_relative_name(relative),
                "size": size,
                "sha256": _sha256_file(path),
            }
        )
    return {
        "format": BACKUP_FORMAT,
        "version": BACKUP_VERSION,
        "created_at": created_at,
        "system": dict(system),
        "directories": list(selection.directories),
        "files": files,
    }


def write_backup_manifest(
    staging_dir: str | Path,
    manifest: Mapping[str, Any],
) -> Path:
    target = Path(staging_dir) / BACKUP_MANIFEST_NAME
    payload = json.dumps(
        manifest,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return atomic_write_bytes(target, payload, overwrite=False, mode=0o600)


_MANIFEST_KEYS = {
    "format",
    "version",
    "created_at",
    "system",
    "directories",
    "files",
}
_MANIFEST_FILE_KEYS = {"path", "size", "sha256"}


def _parse_backup_manifest(raw: bytes) -> dict[str, Any]:
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BackupValidationError("备份清单不是有效 JSON。") from exc
    if not isinstance(data, dict) or set(data) != _MANIFEST_KEYS:
        raise BackupValidationError("备份清单包含缺少或未知字段。")
    if data.get("format") != BACKUP_FORMAT or data.get("version") != BACKUP_VERSION:
        raise BackupValidationError("备份清单格式或版本不受支持。")
    if not isinstance(data.get("system"), dict):
        raise BackupValidationError("备份清单的系统信息不合法。")
    if not isinstance(data.get("created_at"), str) or not data["created_at"].strip():
        raise BackupValidationError("备份清单的创建时间不合法。")
    directories = data.get("directories")
    files = data.get("files")
    if not isinstance(directories, list) or any(
        not isinstance(item, str) for item in directories
    ):
        raise BackupValidationError("备份清单目录列表不合法。")
    if set(directories) - {KEYS_DIR_NAME}:
        raise BackupValidationError("备份清单包含未知目录。")
    if not isinstance(files, list):
        raise BackupValidationError("备份清单文件列表不合法。")
    seen: set[str] = set()
    for item in files:
        if not isinstance(item, dict) or set(item) != _MANIFEST_FILE_KEYS:
            raise BackupValidationError("备份清单文件条目字段不合法。")
        relative = _validate_relative_name(item.get("path"))
        if relative in seen:
            raise BackupValidationError("备份清单包含重复文件。")
        seen.add(relative)
        if not isinstance(item.get("size"), int) or isinstance(item.get("size"), bool) or item["size"] < 0:
            raise BackupValidationError("备份清单文件大小不合法。")
        digest = item.get("sha256")
        if not isinstance(digest, str) or len(digest) != 64 or any(
            c not in "0123456789abcdef" for c in digest
        ):
            raise BackupValidationError("备份清单文件摘要不合法。")
    return data


def validate_backup_directory(
    backup_dir: str | Path,
) -> tuple[BackupSelection, dict[str, Any] | None]:
    """验证备份目录；返回文件选择和有清单时的清单数据。"""
    root = Path(backup_dir)
    manifest_path = root / BACKUP_MANIFEST_NAME
    manifest: dict[str, Any] | None = None
    if manifest_path.exists():
        if _is_link(manifest_path) or not manifest_path.is_file():
            raise BackupValidationError("备份清单不是普通文件。")
        try:
            manifest = _parse_backup_manifest(manifest_path.read_bytes())
        except OSError as exc:
            raise BackupValidationError("无法读取备份清单。") from exc
    selection = scan_backup_root(
        root,
        ignore_names=(BACKUP_MANIFEST_NAME,) if manifest is not None else (),
    )
    if manifest is not None:
        listed = {item["path"]: item for item in manifest["files"]}
        if set(listed) != set(selection.files):
            raise BackupValidationError("备份清单与实际文件列表不一致。")
        if set(manifest["directories"]) != set(selection.directories):
            raise BackupValidationError("备份清单与实际目录列表不一致。")
        for relative, item in listed.items():
            path = selection.files[relative]
            try:
                size = path.stat().st_size
            except OSError as exc:
                raise BackupValidationError("无法读取备份文件大小。") from exc
            if size != item["size"]:
                raise BackupValidationError("备份文件大小与清单不一致。")
            if _sha256_file(path) != item["sha256"]:
                raise BackupValidationError("备份文件摘要与清单不一致。")
    return selection, manifest


def snapshot_sqlite_database(
    source: str | Path,
    destination: str | Path,
) -> Path:
    """使用 SQLite backup API 生成一致性快照，而不是抢占式复制活跃 DB 文件。"""
    source_path = Path(source)
    destination_path = Path(destination)
    if not source_path.is_file():
        raise BackupValidationError("SQLite 源数据库不存在。")
    if destination_path.exists():
        raise BackupValidationError("SQLite 快照目标已存在，拒绝覆盖。")
    destination_path.parent.mkdir(parents=True, exist_ok=True)
    source_connection = None
    destination_connection = None
    try:
        source_connection = sqlite3.connect(str(source_path), timeout=5.0)
        destination_connection = sqlite3.connect(str(destination_path), timeout=5.0)
        source_connection.backup(destination_connection)
        check = destination_connection.execute("PRAGMA integrity_check").fetchone()
        if check is None or check[0] != "ok":
            raise BackupValidationError("SQLite 一致性快照完整性检查失败。")
        destination_connection.commit()
    except BackupValidationError:
        raise
    except sqlite3.Error as exc:
        raise BackupValidationError("无法创建 SQLite 一致性快照。") from exc
    finally:
        if destination_connection is not None:
            destination_connection.close()
        if source_connection is not None:
            source_connection.close()
    return destination_path


def copy_validation_to_directory(
    selection: BackupSelection,
    destination: str | Path,
) -> None:
    """把已校验的文件复制到新的目标目录（用于恢复暂存）。"""
    target = Path(destination)
    if target.exists() and any(target.iterdir()):
        raise BackupValidationError("恢复暂存目录必须为空。")
    target.mkdir(parents=True, exist_ok=True)
    for directory in selection.directories:
        (target / directory).mkdir(parents=True, exist_ok=True)
    for relative, source in selection.files.items():
        destination_file = target / relative
        destination_file.parent.mkdir(parents=True, exist_ok=True)
        with source.open("rb") as src, destination_file.open("xb") as dst:
            while True:
                chunk = src.read(1024 * 1024)
                if not chunk:
                    break
                dst.write(chunk)


__all__ = [
    "BACKUP_MANIFEST_NAME",
    "BACKUP_FORMAT",
    "BACKUP_VERSION",
    "BackupValidationError",
    "BackupSelection",
    "scan_backup_root",
    "build_backup_manifest",
    "write_backup_manifest",
    "validate_backup_directory",
    "snapshot_sqlite_database",
    "copy_validation_to_directory",
]
