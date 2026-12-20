"""BN254 配对后端适配层。

本模块是 ``campus_file_verify.abe`` 中唯一直接依赖 ``mclbn256`` 的地方。
它封装：

* 群元素和标量类型；
* Type-III 配对、群运算；
* 基于 SHA-256 域分离的 ``HashToG1``；
* 群元素/标量的严格序列化与反序列化；
* 可注入的随机标量源（生产默认使用 ``secrets``）。

``mclbn256`` 1.3.5 的 Windows 轮子在导入时会创建临时目录并立即清理，
而其中 DLL 已被当前进程加载，清理会失败。本项目在加载阶段临时替换
``tempfile.TemporaryDirectory`` 为不自动清理的版本，以兼容该轮子；临时
目录由操作系统临时目录管理。该风险和对策见 ADR-0002。
"""

from __future__ import annotations

import ctypes
import hashlib
import importlib
import importlib.metadata
import secrets
import sys
import tempfile
import threading
from typing import Callable

from .errors import (
    ABEBackendError,
    ABEValidationError,
    InvalidEncodingError,
    RandomnessError,
)

EXPECTED_MCLBN256_VERSION = "1.3.5"
"""requirements.txt / requirements.lock 固定并已适配的 mclbn256 版本。"""

ORDER = 0x2523648240000001BA344D8000000007FF9F800000000010A10000000000000D
"""mclbn256 BN254 标量域/主子群阶（来自 mclbn256 Fr 实现常量）。"""

_ORDER = ORDER

_IMPORT_LOCK = threading.Lock()
_MCL_IMPLEMENTATION = None
_MCL_LIB = None
_MCL_TEMP_DIRECTORY = None


class _DeferredTemporaryDirectory:
    """只创建临时目录、不在进程内清理的替代实现。

    MCL DLL 会被 ctypes 加载直到进程退出。若在导入时删除目录，Windows 会
    因 DLL 正在使用而抛出 PermissionError。保留目录可避免该错误；真正的
    清理由临时目录维护方在进程结束后完成。
    """

    def __init__(self, *args, **kwargs) -> None:  # noqa: D401 - 保持 drop-in 接口
        self._path = tempfile.mkdtemp(prefix="cfv-mclbn256-")
        self.name = self._path

    def cleanup(self) -> None:
        """故意不做进程内清理，见类文档。"""

    def __enter__(self) -> "_DeferredTemporaryDirectory":
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        self.cleanup()


def _load_mcl():
    """加载 mclbn256，并返回其实现子模块。"""
    global _MCL_IMPLEMENTATION, _MCL_LIB, _MCL_TEMP_DIRECTORY
    with _IMPORT_LOCK:
        if _MCL_IMPLEMENTATION is not None:
            return _MCL_IMPLEMENTATION

        try:
            installed_version = importlib.metadata.version("mclbn256")
        except importlib.metadata.PackageNotFoundError as exc:
            raise ABEBackendError(
                "未找到 mclbn256 配对库。请按 requirements.txt 安装 "
                f"mclbn256=={EXPECTED_MCLBN256_VERSION}。"
            ) from exc
        if installed_version != EXPECTED_MCLBN256_VERSION:
            raise ABEBackendError(
                "不支持的 mclbn256 版本：需要 "
                f"{EXPECTED_MCLBN256_VERSION}，当前为 {installed_version}。"
            )

        package = sys.modules.get("mclbn256")
        if package is None:
            original_temporary_directory = tempfile.TemporaryDirectory
            tempfile.TemporaryDirectory = _DeferredTemporaryDirectory
            try:
                package = importlib.import_module("mclbn256")
            except Exception as exc:  # pragma: no cover - 依赖缺失时只走此分支
                raise ABEBackendError(
                    "无法加载 mclbn256 配对库。请按 requirements.txt 安装 "
                    "mclbn256==1.3.5。"
                ) from exc
            finally:
                tempfile.TemporaryDirectory = original_temporary_directory
        try:
            implementation = importlib.import_module("mclbn256.mclbn256")
            library = implementation.lib
        except Exception as exc:  # pragma: no cover - 依赖损坏时只走此分支
            raise ABEBackendError("mclbn256 已导入但其底层实现不可用。") from exc
        if library is None:
            raise ABEBackendError("mclbn256 未提供可用的 BN254 库。")
        _MCL_IMPLEMENTATION = implementation
        _MCL_LIB = library
        _MCL_TEMP_DIRECTORY = getattr(implementation, "temp_dir", None)
        return implementation


try:
    _IMPL = _load_mcl()
except ABEBackendError:
    raise
except Exception as exc:  # pragma: no cover - 仅在环境损坏时触发
    raise ABEBackendError("ABE 配对后端初始化失败。") from exc

Fr = _IMPL.Fr
"""标量类型（mclbn256.Fr）。"""

G1 = _IMPL.G1
"""G1 群元素类型。"""

G2 = _IMPL.G2
"""G2 群元素类型。"""

GT = _IMPL.GT
"""GT 群元素类型。"""

# 与当前 mclbn256 1.3.5 / BN254 套件绑定的固定编码长度。
SCALAR_BYTES = 32
G1_BYTES = 32
G2_BYTES = 64
GT_BYTES = 384

RandomBelow = Callable[[int], int]
_MAX_NONZERO_DRAW_ATTEMPTS = 1024


# ------------------------------------------------------------------ 标量


def scalar(value: int) -> Fr:
    """从整数构造模群阶的标量。"""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ABEValidationError("标量必须由整数构造。")
    return Fr(value % _ORDER)


def scalar_to_int(value: Fr) -> int:
    """把标量转换为 [0, order) 的 Python 整数。"""
    if not isinstance(value, Fr):
        raise ABEValidationError("期望 Fr 标量类型。")
    return int(value) % _ORDER


def scalar_inverse(value: Fr) -> Fr:
    """返回非零标量的乘法逆元。"""
    if not isinstance(value, Fr):
        raise ABEValidationError("期望 Fr 标量类型。")
    if value.is_zero():
        raise ABEValidationError("零标量没有乘法逆元。")
    return ~value


def _draw_below(rng: RandomBelow | None, bound: int) -> int:
    if bound <= 0:
        raise RandomnessError("随机数上界必须为正。")
    if rng is None:
        return secrets.randbelow(bound)
    value = rng(bound)
    if isinstance(value, bool) or not isinstance(value, int):
        raise RandomnessError("测试随机源必须返回整数。")
    if not 0 <= value < bound:
        raise RandomnessError("测试随机源返回值超出 [0, bound) 范围。")
    return value


def random_scalar(rng: RandomBelow | None = None) -> Fr:
    """采样 Zp 中的标量；生产环境默认使用 secrets。"""
    return Fr(_draw_below(rng, _ORDER))


def random_nonzero_scalar(rng: RandomBelow | None = None) -> Fr:
    """采样 Zp* 中的非零标量。"""
    for _ in range(_MAX_NONZERO_DRAW_ATTEMPTS):
        value = _draw_below(rng, _ORDER)
        if value != 0:
            return Fr(value)
    raise RandomnessError("随机源连续返回零值，无法采样非零标量。")


# --------------------------------------------------------------- 群与配对


def g1_generator() -> G1:
    """返回固定的 G1 生成元 g1。"""
    return G1.base_point()


def g2_generator() -> G2:
    """返回固定的 G2 生成元 g2。"""
    return G2.base_point()


def g1_identity() -> G1:
    return G1()


def g2_identity() -> G2:
    return G2()


def pairing(g1: G1, g2: G2) -> GT:
    """计算 Type-III 配对 e(g1, g2)。"""
    if not isinstance(g1, G1) or not isinstance(g2, G2):
        raise ABEValidationError("配对参数必须是 G1 与 G2 元素。")
    return g1.pairing(g2)


def gt_is_zero(value: GT) -> bool:
    """判断是否为 GT 的零元素（不属于乘法群，非单位元）。

    MCL 的 ``GT()`` 默认值是 FQ12 的零元素；GT 的单位元是 1，由
    ``e(g1,g2)^0`` 得到。两者不能混用。
    """
    if not isinstance(value, GT):
        raise ABEValidationError("期望 GT 元素。")
    return value == GT()


def gt_identity() -> GT:
    """返回 GT 的单位元。"""
    return pairing(g1_generator(), g2_generator()).pow(Fr(0))


def random_gt(rng: RandomBelow | None = None) -> GT:
    """采样一个随机的非单位 GT 元素。

    返回 e(g1, g2)^x（x 为非零标量），可直接作为消息 M 或测试数据。
    """
    return pairing(g1_generator(), g2_generator()).pow(
        random_nonzero_scalar(rng)
    )


# ------------------------------------------------------------ 哈希到 G1


def hash_to_g1(domain: bytes, message: bytes) -> G1:
    """用 ``mclBnG1_hashAndMapTo`` 把消息映射到 G1。

    预像是 ``SHA-256(长度前缀(frame) || domain || message)``，输入带显式
    域分离，使属性哈希 H(u)、H(0||u)、H(1||u) 使用独立随机预言机域。
    该实现不暴露独立哈希的离散对数。
    """
    if not isinstance(domain, bytes) or not isinstance(message, bytes):
        raise ABEValidationError("哈希域和消息必须是 bytes。")
    frame = (
        b"CFVABE-H-v1"
        + len(domain).to_bytes(4, "big")
        + domain
        + len(message).to_bytes(8, "big")
        + message
    )
    digest = hashlib.sha256(frame).digest()
    point = G1()
    return_code = _MCL_LIB.mclBnG1_hashAndMapTo(
        point.d, ctypes.c_char_p(digest), len(digest)
    )
    if return_code != 0:
        raise ABEBackendError("MCL HashToG1 调用失败。")
    if point.zero() or not point.valid() or not point.valid_order():
        raise ABEBackendError("MCL HashToG1 返回了无效群元素。")
    return point


# ------------------------------------------------------------- 序列化


def _as_bytes(data: bytes | bytearray, expected_length: int, label: str) -> bytes:
    if not isinstance(data, (bytes, bytearray)):
        raise InvalidEncodingError(f"{label} 编码必须是 bytes 或 bytearray。")
    raw = bytes(data)
    if len(raw) != expected_length:
        raise InvalidEncodingError(
            f"{label} 编码长度错误：期望 {expected_length} 字节，实际 {len(raw)} 字节。"
        )
    return raw


def serialize_g1(point: G1) -> bytes:
    if not isinstance(point, G1):
        raise ABEValidationError("期望 G1 元素。")
    return bytes(point.serialize())


def deserialize_g1(data: bytes | bytearray) -> G1:
    raw = _as_bytes(data, G1_BYTES, "G1")
    try:
        point = G1.deserialize(raw)
    except Exception as exc:
        raise InvalidEncodingError("G1 编码不是合法曲线点。") from exc
    if not point.valid() or not point.valid_order():
        raise InvalidEncodingError("G1 点不在主阶子群中。")
    if bytes(point.serialize()) != raw:
        raise InvalidEncodingError("G1 编码不是规范的序列化形式。")
    return point


def serialize_g2(point: G2) -> bytes:
    if not isinstance(point, G2):
        raise ABEValidationError("期望 G2 元素。")
    return bytes(point.serialize())


def deserialize_g2(data: bytes | bytearray) -> G2:
    raw = _as_bytes(data, G2_BYTES, "G2")
    try:
        point = G2.deserialize(raw)
    except Exception as exc:
        raise InvalidEncodingError("G2 编码不是合法曲线点。") from exc
    if not point.valid() or not point.valid_order():
        raise InvalidEncodingError("G2 点不在主阶子群中。")
    if bytes(point.serialize()) != raw:
        raise InvalidEncodingError("G2 编码不是规范的序列化形式。")
    return point


def serialize_gt(value: GT) -> bytes:
    if not isinstance(value, GT):
        raise ABEValidationError("期望 GT 元素。")
    if gt_is_zero(value):
        raise ABEValidationError("GT 零元素不属于 GT 乘法群，不能序列化。")
    return bytes(value.serialize())


def deserialize_gt(data: bytes | bytearray) -> GT:
    raw = _as_bytes(data, GT_BYTES, "GT")
    try:
        value = GT.deserialize(raw)
    except Exception as exc:
        raise InvalidEncodingError("GT 编码无效。") from exc
    if bytes(value.serialize()) != raw:
        raise InvalidEncodingError("GT 编码不是规范的序列化形式。")
    if gt_is_zero(value):
        raise InvalidEncodingError("GT 编码表示零元素，不是合法的 GT 群元素。")
    return value


def serialize_scalar(value: Fr) -> bytes:
    if not isinstance(value, Fr):
        raise ABEValidationError("期望 Fr 标量。")
    return bytes(value.serialize())


def deserialize_scalar(data: bytes | bytearray) -> Fr:
    raw = _as_bytes(data, SCALAR_BYTES, "标量")
    try:
        value = Fr.deserialize(raw)
    except Exception as exc:
        raise InvalidEncodingError("标量编码无效。") from exc
    if bytes(value.serialize()) != raw:
        raise InvalidEncodingError("标量编码不是规范的序列化形式。")
    return value


__all__ = [
    "Fr",
    "G1",
    "G2",
    "GT",
    "EXPECTED_MCLBN256_VERSION",
    "ORDER",
    "G1_BYTES",
    "G2_BYTES",
    "GT_BYTES",
    "SCALAR_BYTES",
    "RandomBelow",
    "scalar",
    "scalar_to_int",
    "scalar_inverse",
    "random_scalar",
    "random_nonzero_scalar",
    "g1_generator",
    "g2_generator",
    "g1_identity",
    "g2_identity",
    "pairing",
    "gt_is_zero",
    "gt_identity",
    "random_gt",
    "hash_to_g1",
    "serialize_g1",
    "deserialize_g1",
    "serialize_g2",
    "deserialize_g2",
    "serialize_gt",
    "deserialize_gt",
    "serialize_scalar",
    "deserialize_scalar",
]
