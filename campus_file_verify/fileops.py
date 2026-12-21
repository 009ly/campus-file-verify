"""原子文件写入与无覆盖提交。

本项目在多个入口使用“临时文件 + 原子提交”，但 Python 的 ``os.replace``
在目标已存在时会覆盖目标。本模块用于统一实现：

* 默认 no-clobber：提交动作本身在目标文件系统上拒绝已存在目标；
* 显式 overwrite：调用方明确授权后才使用 ``os.replace``；
* 临时文件始终与目标同目录，写完 flush + fsync 后再提交；
* 失败只清理本次操作拥有的临时文件，不触碰目标；
* 不支持安全 no-clobber 语义的文件系统上不静默退回 replace。

Windows 的 ``os.rename`` 在目标存在时会失败；POSIX 使用同文件系统 hard link
创建目标，再删除临时文件。POSIX 文件系统不支持 hard link 时直接报错，
由调用方决定是否给出更明确的用户提示。
"""

from __future__ import annotations

import os
import shutil
import tempfile
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import BinaryIO

_CHUNK_SIZE = 4 * 1024 * 1024


def _target(path: str | Path) -> Path:
    return Path(path).expanduser().resolve()


def _fsync_directory(directory: Path) -> None:
    """尽量把目录项变化刷盘；Windows 不支持目录 fsync 时跳过。"""
    if os.name == "nt":
        return
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    try:
        fd = os.open(directory, flags)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _commit_temporary(temp_path: Path, target: Path, *, overwrite: bool) -> None:
    """把已经刷盘的临时文件提交到目标；默认原子拒绝覆盖。"""
    if overwrite:
        os.replace(temp_path, target)
    elif os.name == "nt":
        # Windows: rename 不替换已存在的目标，失败发生在原子重命名中。
        os.rename(temp_path, target)
    else:
        # POSIX: link(2) 在目标已存在时原子失败；之后删除临时链接。
        os.link(temp_path, target)
        try:
            temp_path.unlink()
        except OSError:
            # 目标已经成功发布；清理临时文件失败不应误报目标失败。
            pass
    _fsync_directory(target.parent)


@contextmanager
def atomic_output(
    path: str | Path,
    *,
    overwrite: bool = False,
    mode: int | None = None,
) -> Iterator[BinaryIO]:
    """提供同目录临时文件句柄，退出上下文后原子提交。

    默认拒绝覆盖已有目标。上下文内发生的任何异常都会清理临时文件，并保留
    原有目标不变。目标目录不存在时抛出 ``FileNotFoundError``。
    """
    target = _target(path)
    if target.exists() and not overwrite:
        raise FileExistsError("目标文件已存在，拒绝覆盖。")
    parent = target.parent
    if not parent.is_dir():
        raise FileNotFoundError("目标目录不存在。")
    fd, temp_name = tempfile.mkstemp(
        dir=parent,
        prefix=f".{target.name}.",
        suffix=".tmp",
    )
    temp_path = Path(temp_name)
    committed = False
    try:
        with os.fdopen(fd, "wb") as handle:
            try:
                yield handle
                handle.flush()
                os.fsync(handle.fileno())
            except BaseException:
                # 确保文件句柄在异常时仍由上下文管理器关闭。
                raise
        if mode is not None:
            try:
                os.chmod(temp_path, mode)
            except OSError:
                pass
        _commit_temporary(temp_path, target, overwrite=overwrite)
        committed = True
        if mode is not None:
            try:
                os.chmod(target, mode)
            except OSError:
                pass
    finally:
        if not committed:
            try:
                temp_path.unlink()
            except OSError:
                pass


def atomic_write_bytes(
    path: str | Path,
    payload: bytes,
    *,
    overwrite: bool = False,
    mode: int | None = None,
) -> Path:
    """原子写出一段字节。"""
    if not isinstance(payload, (bytes, bytearray)):
        raise TypeError("原子写入载荷必须是 bytes。")
    target = _target(path)
    with atomic_output(target, overwrite=overwrite, mode=mode) as handle:
        handle.write(payload)
    return target


@contextmanager
def file_lock(path: str | Path, *, timeout: float = 10.0) -> Iterator[None]:
    """跨进程独占文件锁；超时抛出 TimeoutError，不静默继续写入。"""
    if not isinstance(timeout, (int, float)) or isinstance(timeout, bool) or timeout < 0:
        raise ValueError("锁等待时间必须是非负秒数。")
    lock_path = _target(path)
    if not lock_path.parent.is_dir():
        raise FileNotFoundError("锁文件所在目录不存在。")
    fd = os.open(
        lock_path,
        os.O_RDWR | os.O_CREAT,
        0o600,
    )
    acquired = False
    try:
        if os.fstat(fd).st_size == 0:
            os.write(fd, b"\0")
        deadline = time.monotonic() + timeout
        while True:
            try:
                os.lseek(fd, 0, os.SEEK_SET)
                if os.name == "nt":
                    import msvcrt

                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                acquired = True
                break
            except OSError as exc:
                if time.monotonic() >= deadline:
                    raise TimeoutError("等待本地 ABE 写锁超时；请确认没有其他进程正在操作。") from exc
                time.sleep(0.05)
        yield
    finally:
        if acquired:
            try:
                os.lseek(fd, 0, os.SEEK_SET)
                if os.name == "nt":
                    import msvcrt

                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
        os.close(fd)


def atomic_copy_file(
    source: str | Path,
    destination: str | Path,
    *,
    overwrite: bool = False,
    mode: int | None = None,
    chunk_size: int = _CHUNK_SIZE,
) -> Path:
    """把一个文件复制为目标路径，目标默认不允许覆盖。"""
    source_path = _target(source)
    if not source_path.is_file():
        raise FileNotFoundError("源文件不存在或不是文件。")
    if not isinstance(chunk_size, int) or isinstance(chunk_size, bool) or chunk_size < 1:
        raise ValueError("复制块大小必须是正整数。")
    target = _target(destination)
    with source_path.open("rb") as source_handle, atomic_output(
        target, overwrite=overwrite, mode=mode
    ) as destination_handle:
        shutil.copyfileobj(source_handle, destination_handle, length=chunk_size)
    return target


__all__ = [
    "atomic_output",
    "atomic_write_bytes",
    "atomic_copy_file",
    "file_lock",
]
