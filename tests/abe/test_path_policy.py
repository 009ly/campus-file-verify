"""分发目录隔离策略与共享路径比较测试。"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from campus_file_verify.abe.authority import AbeAuthority
from campus_file_verify.abe.errors import ABEFileError
from campus_file_verify.abe.service import AbeService
from campus_file_verify.abe.store import AbeStore
from campus_file_verify.config import AppPaths
from campus_file_verify.path_safety import (
    PathPolicyError,
    validate_distribution_directory,
)


def _paths(tmp_path: Path) -> AppPaths:
    paths = AppPaths(tmp_path / "data", distribution_dir=tmp_path / "shared")
    paths.ensure()
    paths.distribution_dir.mkdir()
    return paths


def test_distribution_directory_cannot_overlap_private_data(tmp_path: Path) -> None:
    paths = _paths(tmp_path)
    for candidate in (
        paths.data_dir,
        paths.abe_data_dir,
        paths.keys_dir,
        paths.abe_data_dir.parent,
        tmp_path,
    ):
        with pytest.raises(PathPolicyError):
            validate_distribution_directory(paths, candidate)
    assert validate_distribution_directory(paths, paths.distribution_dir)


def test_distribution_directory_rejects_key_or_database_markers(tmp_path: Path) -> None:
    paths = _paths(tmp_path)
    for marker in ("app.db", "msk.enc", "aa-signing.vault.json", "recipient.cfvakey"):
        candidate = tmp_path / f"candidate-{marker.replace('.', '-')}"
        candidate.mkdir()
        (candidate / marker).write_bytes(b"not-a-real-secret")
        with pytest.raises(PathPolicyError):
            validate_distribution_directory(paths, candidate)


def test_distribution_directory_rejects_symlink_or_junction_to_abe_data(
    tmp_path: Path,
) -> None:
    paths = _paths(tmp_path)
    link = tmp_path / "link-to-abe"
    created_as_junction = False
    try:
        link.symlink_to(paths.abe_data_dir, target_is_directory=True)
    except (OSError, NotImplementedError) as exc:
        if os.name != "nt":
            pytest.skip(f"当前环境不能创建符号链接：{exc}")
        result = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(link), str(paths.abe_data_dir)],
            capture_output=True,
            text=True,
        )
        if result.returncode != 0:
            pytest.skip(f"当前环境不能创建 junction 或符号链接：{result.stderr.strip()}")
        created_as_junction = True
    try:
        with pytest.raises(PathPolicyError):
            validate_distribution_directory(paths, link)
    finally:
        if link.is_symlink():
            link.unlink()
        elif created_as_junction and link.is_junction():
            os.rmdir(link)


def test_service_rejects_parent_and_abe_data_as_distribution(tmp_path: Path) -> None:
    paths = _paths(tmp_path)
    store = AbeStore(paths.abe_db_path)
    store.initialize()
    authority = AbeAuthority(paths, store)
    service = AbeService(paths, store, authority)

    with pytest.raises(ABEFileError):
        service.set_distribution_directory(paths.data_dir)
    with pytest.raises(ABEFileError):
        service.set_distribution_directory(paths.abe_data_dir)
    with pytest.raises(ABEFileError):
        service.set_distribution_directory(tmp_path)
    assert service.get_distribution_directory() == paths.distribution_dir
    assert service.set_distribution_directory(paths.distribution_dir) == paths.distribution_dir
    assert service.get_distribution_directory() == paths.distribution_dir


@pytest.mark.skipif(os.name != "nt", reason="Windows 路径不区分大小写")
def test_windows_case_insensitive_protected_path_comparison(tmp_path: Path) -> None:
    paths = _paths(tmp_path)
    candidate = Path(str(paths.abe_data_dir).upper())
    with pytest.raises(PathPolicyError):
        validate_distribution_directory(paths, candidate)
