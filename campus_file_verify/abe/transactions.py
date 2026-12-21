"""ABE 公开参数的多文件成组提交与恢复。

公开参数由 ``pk.json``、``schema.json`` 以及可选的签名清单组成。这些文件
必须一起更新，否则第二次写入失败会留下版本不可判定的参数。本模块采用
同目录事务目录 + 文件备份 + 状态日志；正常失败立即回滚，进程异常退出后
在下一次 ``AbeAuthority`` 初始化时恢复。
"""

from __future__ import annotations

import json
import secrets
import shutil
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from ..fileops import atomic_write_bytes
from .errors import ABEAuthorityError


class PublicFileTransactionError(ABEAuthorityError):
    """公开参数成组提交失败或恢复失败。"""


_TXN_PREFIX = ".public-params-txn-"
_JOURNAL_NAME = "journal.json"


def _validate_name(name: str) -> str:
    if (
        not isinstance(name, str)
        or not name
        or "/" in name
        or "\\" in name
        or name in {".", ".."}
        or Path(name).name != name
    ):
        raise PublicFileTransactionError("公开参数事务文件名不合法。")
    return name


def _write_journal(txn_dir: Path, payload: dict[str, Any]) -> None:
    atomic_write_bytes(
        txn_dir / _JOURNAL_NAME,
        json.dumps(
            payload,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8"),
        overwrite=True,
        mode=0o600,
    )


def _remove_tree(path: Path) -> None:
    try:
        shutil.rmtree(path)
    except OSError as exc:
        raise PublicFileTransactionError("无法清理公开参数事务目录。") from exc


def _restore_previous(
    txn_dir: Path,
    names: Iterable[str],
    *,
    had_old: Mapping[str, bool],
) -> None:
    target_dir = txn_dir.parent
    old_dir = txn_dir / "old"
    for name in sorted(set(names)):
        target = target_dir / name
        old = old_dir / name
        if had_old.get(name) and old.is_file():
            try:
                atomic_write_bytes(target, old.read_bytes(), overwrite=True, mode=0o644)
            except OSError as exc:
                raise PublicFileTransactionError(
                    "公开参数事务回滚失败；请检查事务目录并手工恢复。"
                ) from exc
        else:
            try:
                target.unlink(missing_ok=True)
            except OSError as exc:
                raise PublicFileTransactionError(
                    "公开参数事务回滚清理失败；请检查事务目录并手工恢复。"
                ) from exc


def _recover_transaction(txn_dir: Path) -> None:
    journal_path = txn_dir / _JOURNAL_NAME
    try:
        payload = json.loads(journal_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PublicFileTransactionError(
            "发现损坏的公开参数事务目录，拒绝继续；请人工检查后恢复。"
        ) from exc
    if not isinstance(payload, dict) or payload.get("version") != 1:
        raise PublicFileTransactionError("公开参数事务日志格式不受支持。")
    state = payload.get("state")
    if state == "committed":
        _remove_tree(txn_dir)
        return
    if state != "prepared":
        raise PublicFileTransactionError("公开参数事务状态不合法。")
    had_old = payload.get("had_old")
    if not isinstance(had_old, dict) or any(not isinstance(v, bool) for v in had_old.values()):
        raise PublicFileTransactionError("公开参数事务备份状态不合法。")
    _restore_previous(
        txn_dir,
        set(payload.get("writes", [])) | set(payload.get("removes", [])),
        had_old=had_old,
    )
    _remove_tree(txn_dir)


def recover_pending_public_parameter_transactions(data_dir: str | Path) -> int:
    """恢复上一次进程异常退出遗留的公开参数事务；返回处理的数量。"""
    root = Path(data_dir)
    if not root.is_dir():
        return 0
    recovered = 0
    for txn_dir in sorted(root.glob(f"{_TXN_PREFIX}*")):
        if not txn_dir.is_dir():
            continue
        _recover_transaction(txn_dir)
        recovered += 1
    return recovered


def commit_public_parameter_group(
    data_dir: str | Path,
    *,
    writes: Mapping[str, bytes],
    removes: Iterable[str] = (),
    overwrite: bool = False,
) -> None:
    """把若干公开参数文件作为一个可恢复的组提交。

    ``overwrite=False`` 时所有目标文件必须不存在；失败时回滚到调用前状态。
    """
    if not isinstance(writes, Mapping) or not writes:
        raise PublicFileTransactionError("公开参数事务至少需要一个写入文件。")
    root = Path(data_dir).expanduser().resolve()
    if not root.is_dir():
        raise PublicFileTransactionError("ABE 数据目录不存在。")
    normalized_writes = {_validate_name(name): writes[name] for name in writes}
    normalized_removes = {_validate_name(name) for name in removes}
    if set(normalized_writes) & normalized_removes:
        raise PublicFileTransactionError("同一文件不能同时写入和删除。")
    if any(not isinstance(payload, (bytes, bytearray)) for payload in normalized_writes.values()):
        raise PublicFileTransactionError("公开参数写入内容必须是字节串。")

    names = set(normalized_writes) | normalized_removes
    if not overwrite and any((root / name).exists() for name in names):
        raise PublicFileTransactionError("目标公开参数文件已存在，拒绝覆盖。")

    txn_dir = root / f"{_TXN_PREFIX}{secrets.token_hex(8)}"
    try:
        (txn_dir / "new").mkdir(parents=True)
        (txn_dir / "old").mkdir()
    except OSError as exc:
        raise PublicFileTransactionError("无法创建公开参数事务目录。") from exc

    had_old: dict[str, bool] = {}
    journal: dict[str, Any] = {
        "version": 1,
        "state": "prepared",
        "writes": sorted(normalized_writes),
        "removes": sorted(normalized_removes),
        "had_old": had_old,
    }
    prepared = False
    written: list[str] = []
    removed: list[str] = []
    try:
        for name in sorted(names):
            target = root / name
            if target.exists():
                if not target.is_file():
                    raise PublicFileTransactionError("公开参数目标路径不是普通文件。")
                try:
                    old_bytes = target.read_bytes()
                except OSError as exc:
                    raise PublicFileTransactionError("无法备份旧公开参数。") from exc
                atomic_write_bytes(txn_dir / "old" / name, old_bytes, overwrite=True, mode=0o600)
                had_old[name] = True
            else:
                had_old[name] = False
        for name, payload in normalized_writes.items():
            atomic_write_bytes(txn_dir / "new" / name, bytes(payload), overwrite=True, mode=0o600)
        _write_journal(txn_dir, journal)
        prepared = True
        for name in sorted(normalized_writes):
            payload = (txn_dir / "new" / name).read_bytes()
            atomic_write_bytes(
                root / name,
                payload,
                overwrite=(overwrite or had_old[name]),
                mode=0o644,
            )
            written.append(name)
        for name in sorted(normalized_removes):
            try:
                (root / name).unlink(missing_ok=True)
            except OSError as exc:
                raise PublicFileTransactionError("无法删除旧公开参数文件。") from exc
            removed.append(name)
        journal["state"] = "committed"
        _write_journal(txn_dir, journal)
    except BaseException:
        # 运行期失败只回滚本次已经修改过的目标，避免误删并发进程刚创建的文件。
        if prepared:
            try:
                _restore_previous(
                    txn_dir,
                    written + removed,
                    had_old=had_old,
                )
                _remove_tree(txn_dir)
            except Exception as recovery_exc:
                raise PublicFileTransactionError(
                    f"公开参数事务失败且自动回滚失败：{recovery_exc}"
                ) from recovery_exc
        else:
            try:
                _remove_tree(txn_dir)
            except PublicFileTransactionError:
                pass
        raise
    else:
        # 已提交状态写入后，清理目录失败不能反向回滚成功结果；下一次初始化
        # 会按 committed 状态完成清理。
        try:
            _remove_tree(txn_dir)
        except PublicFileTransactionError:
            pass


__all__ = [
    "PublicFileTransactionError",
    "recover_pending_public_parameter_transactions",
    "commit_public_parameter_group",
]
