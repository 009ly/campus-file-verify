"""逻辑文件路径键。

同一台电脑上，同一路径（忽略 Windows 大小写与符号链接/junction 差异）用于
自动归并文件版本。路径键只用于本地归并，不写入公开密文包或审计公开字段。
"""

from __future__ import annotations

import os
from pathlib import Path


def file_path_key(path: str | Path) -> str:
    """返回稳定的文件绝对路径键；文件不必仍存在。"""
    raw = str(path).strip()
    if not raw:
        raise ValueError("文件路径不能为空。")
    try:
        resolved = Path(raw).expanduser().resolve(strict=False)
    except (OSError, RuntimeError):
        resolved = Path(os.path.abspath(os.path.expanduser(raw)))
    return os.path.normcase(os.path.normpath(str(resolved)))


__all__ = ["file_path_key"]
