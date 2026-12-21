"""ABE 有效分发目录解析及其隔离策略。

分发目录有三个可能的来源：本次调用显式传入、SQLite ``settings`` 中保存的
用户选择、``AppPaths`` 的默认配置。无论来自哪个入口，都必须经过同一份
路径隔离检查，避免签发密钥或备份时信任一个互相重叠的目录。
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from ..config import AppPaths
from ..path_safety import (
    PathPolicyError,
    canonical_path,
    decode_path_list,
    encode_path_list,
    validate_backup_destination,
    validate_distribution_directory,
)

if TYPE_CHECKING:  # pragma: no cover - 仅类型检查
    from .store import AbeStore

SETTING_DISTRIBUTION_DIR = "distribution_dir"
SETTING_KNOWN_BACKUPS = "known_backup_dirs"


class DistributionConfig:
    """基于同一 SQLite 设置的有效分发目录/备份目录策略。"""

    def __init__(self, paths: AppPaths, store: "AbeStore") -> None:
        self.paths = paths
        self.store = store

    def known_backup_dirs(self) -> tuple[Path, ...]:
        raw = self.store.get_setting(SETTING_KNOWN_BACKUPS)
        return decode_path_list(raw)

    def effective_directory(
        self,
        supplied: str | Path | None = None,
        *,
        require_exists: bool = False,
    ) -> Path:
        if supplied is not None:
            candidate: str | Path = supplied
        else:
            stored = self.store.get_setting(SETTING_DISTRIBUTION_DIR)
            candidate = stored if stored else self.paths.distribution_dir
        return validate_distribution_directory(
            self.paths,
            candidate,
            extra_protected=self.known_backup_dirs(),
            require_exists=require_exists,
        )

    def validate_for_setting(
        self,
        directory: str | Path,
        *,
        extra_protected: tuple[str | Path, ...] = (),
    ) -> Path:
        resolved = validate_distribution_directory(
            self.paths,
            directory,
            extra_protected=tuple(self.known_backup_dirs()) + tuple(extra_protected),
            require_exists=True,
        )
        self.store.set_setting(SETTING_DISTRIBUTION_DIR, str(resolved))
        return resolved

    def validate_backup_destination(self, destination: str | Path) -> Path:
        effective = self.effective_directory()
        return validate_backup_destination(
            self.paths,
            destination,
            effective_distribution=effective,
            extra_protected=self.known_backup_dirs(),
        )

    def remember_backup(self, directory: str | Path) -> None:
        resolved = canonical_path(directory, label="备份目录")
        current = list(self.known_backup_dirs())
        if any(str(existing) == str(resolved) for existing in current):
            return
        current.append(resolved)
        self.store.set_setting(SETTING_KNOWN_BACKUPS, encode_path_list(current))

    def is_valid_effective_path(self) -> bool:
        try:
            self.effective_directory()
        except PathPolicyError:
            return False
        return True


__all__ = [
    "SETTING_DISTRIBUTION_DIR",
    "SETTING_KNOWN_BACKUPS",
    "DistributionConfig",
]
