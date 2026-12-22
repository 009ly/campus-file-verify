"""命令行入口的 UTF-8 标准流设置。

Windows 英文环境（CP1252）或重定向输出时，Python/PyInstaller 可能按系统
ANSI 代码页初始化解码器，导致中文 ``print`` 抛出 ``UnicodeEncodeError``。
CLI 入口统一在解析参数前把 stdout/stderr 重配为 UTF-8；窗口模式下流可能为
``None``，非标准流也可能不支持 ``reconfigure``，这些情况安全跳过。
"""

from __future__ import annotations

import io
import sys
from typing import TextIO


def _reconfigure_stream(stream: TextIO) -> TextIO | None:
    """把单个文本流配置为 UTF-8；返回需要替换的新流（无则返回 None）。"""
    reconfigure = getattr(stream, "reconfigure", None)
    if callable(reconfigure):
        try:
            reconfigure(encoding="utf-8", errors="replace")
            return None
        except (AttributeError, ValueError, OSError, RuntimeError, io.UnsupportedOperation):
            pass
    buffer = getattr(stream, "buffer", None)
    if buffer is None:
        return None
    try:
        return io.TextIOWrapper(
            buffer,
            encoding="utf-8",
            errors="replace",
        )
    except (AttributeError, ValueError, OSError, RuntimeError, TypeError, io.UnsupportedOperation):
        return None


def configure_utf8_stdio() -> None:
    """将当前进程的 stdout/stderr 统一为 UTF-8，兼容冻结与窗口模式。"""
    for name in ("stdout", "stderr"):
        stream = getattr(sys, name, None)
        if stream is None:
            continue
        replacement = _reconfigure_stream(stream)
        if replacement is not None:
            setattr(sys, name, replacement)


__all__ = ["configure_utf8_stdio"]
