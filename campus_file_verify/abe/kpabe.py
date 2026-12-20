"""FABESA 图 4 KP-ABE 核心算法。

本模块严格对应论文 Fig. 4 的四个算法，接口使用 snake_case：

* :func:`setup`     —— Setup(1^λ)
* :func:`keygen`    —— KeyGen(pk, msk, A=(M, π))
* :func:`encrypt`   —— Enc(pk, S={u_i}, msg)
* :func:`decrypt`   —— Dec(ct, sk)

消息空间是 GT；调用方需要从 ``pairing.random_gt`` 或配对结果产生消息。
属性集/发送策略适配、混合文件加密、密钥文件、AA 存储和界面分别在
``adaptation.py``、``hybrid.py``/``envelope.py``、``keyfiles.py``、``store.py``/
``authority.py`` 与 ``ui/abe_window.py`` 中实现；本模块保持论文图 4 核心算法。

安全边界：图 4 是 IND-CPA 的 ABE。ABE 本身不提供发送者认证、明文完整性
或 CCA 安全；混合加密层使用 AES-GCM 清单和文件块检测错误密钥或篡改。
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Iterable

from .errors import (
    ABEValidationError,
    DecryptionError,
    InvalidAttributeError,
    InvalidPolicyError,
    PolicyNotSatisfiedError,
    RandomnessError,
)
from .msp import AccessPolicy, PolicyNode
from .pairing import (
    Fr,
    G1,
    G2,
    GT,
    ORDER,
    RandomBelow,
    g1_generator,
    g2_generator,
    gt_is_zero,
    hash_to_g1,
    pairing,
    random_nonzero_scalar,
    random_scalar,
    scalar_to_int,
    serialize_g2,
    serialize_gt,
)
from .schema import Attribute

SUITE_ID = "fabesa-fig4-kpabe-mcl-bn254-v1"

# 域分离标签：H(u)、H(0||u)、H(1||u) 必须是三个独立随机预言机域。
_HASH_DOMAIN_ATTRIBUTE = b"cfv-abe/v1/attribute"
_HASH_DOMAIN_ATTRIBUTE_ZERO = b"cfv-abe/v1/attribute/zero"
_HASH_DOMAIN_ATTRIBUTE_ONE = b"cfv-abe/v1/attribute/one"
_MAX_SCALAR_ATTEMPTS = 1024


@dataclass(frozen=True, slots=True)
class PublicKey:
    """图 4 公钥中的非固定部分。

    群参数、生成元 g1/g2 以及哈希函数 H 由 ``SUITE_ID`` 固定；本对象保存
    ``g2^b1``、``g2^b2`` 和 ``e(g1,g2)^α``。
    """

    g2_b1: G2
    g2_b2: G2
    egg_alpha: GT


@dataclass(frozen=True, slots=True, repr=False)
class MasterSecretKey:
    """主私钥 msk = (α, b1, b2)。**只应由属性权威持有。**"""

    alpha: Fr
    b1: Fr
    b2: Fr

    def __repr__(self) -> str:
        return "MasterSecretKey(<redacted>)"


@dataclass(frozen=True, slots=True, repr=False)
class SecretKey:
    """绑定访问策略 A=(M, π) 的接收者密钥。"""

    policy: AccessPolicy
    sk1: G2
    sk2: tuple[G1, ...]
    sk3: tuple[G1, ...]
    sk4: tuple[G1, ...]

    def __repr__(self) -> str:
        return f"SecretKey(policy_rows={self.policy.row_count}, <redacted>)"


@dataclass(frozen=True, slots=True)
class Ciphertext:
    """绑定属性集合 S 的图 4 密文。

    ``attributes`` 与 ``ct1`` 一一对应；``ct2``、``ct3``、``ct4`` 是 G2 元素，
    ``ct5`` 是 GT 消息项。
    """

    attributes: tuple[Attribute, ...]
    ct1: tuple[G1, ...]
    ct2: G2
    ct3: G2
    ct4: G2
    ct5: GT

    @property
    def blocks(self) -> "CiphertextBlocks":
        """返回不含属性明文的密文分量，用于密文包序列化和 A2BE 解密。"""
        return CiphertextBlocks(
            ct1=self.ct1,
            ct2=self.ct2,
            ct3=self.ct3,
            ct4=self.ct4,
            ct5=self.ct5,
        )


@dataclass(frozen=True, slots=True)
class CiphertextBlocks:
    """图 4 密文的群元素分量（不含属性列表）。

    ``ct1`` 的顺序由发送条件/属性字典的维度顺序决定。接收者在不知道受限
    属性具体值时，仍可按公开属性名称选择接收者密钥策略行，并把策略行与
    ``ct1`` 位置对应后进行 A2BE 解密。
    """

    ct1: tuple[G1, ...]
    ct2: G2
    ct3: G2
    ct4: G2
    ct5: GT


# ------------------------------------------------------------------ 哈希


def attribute_hash(attribute: Attribute) -> G1:
    """H(u)：把属性映射到 G1。"""
    if not isinstance(attribute, Attribute):
        raise InvalidAttributeError("属性哈希输入必须是 Attribute。")
    return hash_to_g1(_HASH_DOMAIN_ATTRIBUTE, attribute.canonical_bytes())


def attribute_hash_zero(attribute: Attribute) -> G1:
    """H(0||u)：用于构造 ct1 和 sk3。"""
    if not isinstance(attribute, Attribute):
        raise InvalidAttributeError("属性哈希输入必须是 Attribute。")
    return hash_to_g1(_HASH_DOMAIN_ATTRIBUTE_ZERO, attribute.canonical_bytes())


def attribute_hash_one(attribute: Attribute) -> G1:
    """H(1||u)：用于构造 ct1 和 sk4。"""
    if not isinstance(attribute, Attribute):
        raise InvalidAttributeError("属性哈希输入必须是 Attribute。")
    return hash_to_g1(_HASH_DOMAIN_ATTRIBUTE_ONE, attribute.canonical_bytes())


# ------------------------------------------------------------ 输入检查


def _validate_public_key(public_key: PublicKey) -> None:
    if not isinstance(public_key, PublicKey):
        raise ABEValidationError("公钥必须是 PublicKey。")
    if not isinstance(public_key.g2_b1, G2) or not isinstance(public_key.g2_b2, G2):
        raise ABEValidationError("公钥中的 g2^b1/g2^b2 必须是 G2 元素。")
    if not isinstance(public_key.egg_alpha, GT):
        raise ABEValidationError("公钥中的 e(g1,g2)^α 必须是 GT 元素。")


def public_key_fingerprint(public_key: PublicKey) -> str:
    """返回 ABE 公钥指纹（同时绑定套件版本与三个公钥分量）。

    该指纹出现在密文包公开头、公钥文件和接收者密钥文件头中，用于发现
    参数错配。它不是签名，不能证明公钥来自某个可信 AA。
    """
    _validate_public_key(public_key)
    preimage = (
        b"cfv-abe/v1/public-key\0"
        + SUITE_ID.encode("ascii")
        + b"\0"
        + serialize_g2(public_key.g2_b1)
        + serialize_g2(public_key.g2_b2)
        + serialize_gt(public_key.egg_alpha)
    )
    return hashlib.sha256(preimage).hexdigest()


def _validate_keypair(public_key: PublicKey, master_secret_key: MasterSecretKey) -> None:
    _validate_public_key(public_key)
    if not isinstance(master_secret_key, MasterSecretKey):
        raise ABEValidationError("主私钥必须是 MasterSecretKey。")
    if not all(
        isinstance(value, Fr)
        for value in (master_secret_key.alpha, master_secret_key.b1, master_secret_key.b2)
    ):
        raise ABEValidationError("主私钥标量必须是 Fr。")
    if master_secret_key.alpha.is_zero():
        raise ABEValidationError("主私钥 α 不能为零。")
    if master_secret_key.b1.is_zero() or master_secret_key.b2.is_zero():
        raise ABEValidationError("主私钥 b1/b2 不能为零。")

    g1 = g1_generator()
    g2 = g2_generator()
    if public_key.g2_b1 != g2 * master_secret_key.b1:
        raise ABEValidationError("公钥 g2^b1 与主私钥不一致。")
    if public_key.g2_b2 != g2 * master_secret_key.b2:
        raise ABEValidationError("公钥 g2^b2 与主私钥不一致。")
    if public_key.egg_alpha != pairing(g1, g2).pow(master_secret_key.alpha):
        raise ABEValidationError("公钥 e(g1,g2)^α 与主私钥不一致。")


def _validate_attribute_sequence(
    attributes: Iterable[Attribute], *, allow_empty: bool = False
) -> tuple[Attribute, ...]:
    try:
        result = tuple(attributes)
    except TypeError as exc:
        raise InvalidAttributeError("属性集合必须是可迭代的 Attribute。") from exc
    if not result and not allow_empty:
        raise InvalidAttributeError("属性集合不能为空。")
    if any(not isinstance(attribute, Attribute) for attribute in result):
        raise InvalidAttributeError("属性集合只能包含 Attribute。")
    if len(set(result)) != len(result):
        raise InvalidAttributeError("属性集合中不能有重复属性。")
    return result


def _validate_message(message: GT) -> None:
    if not isinstance(message, GT):
        raise ABEValidationError("消息必须是 GT 元素。")
    if gt_is_zero(message):
        raise ABEValidationError("消息不能是 GT 零元素。")


def _sample_encryption_scalars(
    rng: RandomBelow | None,
) -> tuple[Fr, Fr, Fr]:
    """采样 s1、s2（非零）并保证 s=s1+s2 非零。"""
    for _ in range(_MAX_SCALAR_ATTEMPTS):
        s1 = random_nonzero_scalar(rng)
        s2 = random_nonzero_scalar(rng)
        s = s1 + s2
        if not s.is_zero():
            return s1, s2, s
    raise RandomnessError("无法采样到和为非零的加密随机标量。")


def _validate_secret_key(secret_key: SecretKey) -> None:
    if not isinstance(secret_key, SecretKey):
        raise ABEValidationError("密钥必须是 SecretKey。")
    if not isinstance(secret_key.policy, AccessPolicy):
        raise ABEValidationError("密钥的访问策略无效。")
    if not isinstance(secret_key.sk1, G2):
        raise ABEValidationError("sk1 必须是 G2 元素。")
    row_count = secret_key.policy.row_count
    for name, values in (
        ("sk2", secret_key.sk2),
        ("sk3", secret_key.sk3),
        ("sk4", secret_key.sk4),
    ):
        if not isinstance(values, tuple) or len(values) != row_count:
            raise ABEValidationError(
                f"{name} 长度必须等于策略行数 {row_count}。"
            )
        if any(not isinstance(value, G1) for value in values):
            raise ABEValidationError(f"{name} 必须全部是 G1 元素。")


def _validate_ciphertext(ciphertext: Ciphertext) -> None:
    if not isinstance(ciphertext, Ciphertext):
        raise ABEValidationError("密文必须是 Ciphertext。")
    attributes = _validate_attribute_sequence(ciphertext.attributes, allow_empty=True)
    if not attributes:
        raise ABEValidationError("密文的属性集合不能为空。")
    if not isinstance(ciphertext.ct1, tuple) or len(ciphertext.ct1) != len(attributes):
        raise ABEValidationError("密文 ct1 数量必须等于属性数量。")
    if any(not isinstance(value, G1) for value in ciphertext.ct1):
        raise ABEValidationError("密文 ct1 必须全部是 G1 元素。")
    for name, value, expected in (
        ("ct2", ciphertext.ct2, G2),
        ("ct3", ciphertext.ct3, G2),
        ("ct4", ciphertext.ct4, G2),
    ):
        if not isinstance(value, expected):
            raise ABEValidationError(f"密文 {name} 类型错误。")
    if not isinstance(ciphertext.ct5, GT):
        raise ABEValidationError("密文 ct5 必须是 GT 元素。")


# ------------------------------------------------------------ 算法实现


def setup(*, rng: RandomBelow | None = None) -> tuple[PublicKey, MasterSecretKey]:
    """Setup(1^λ)：生成系统公钥和主私钥。

    ``rng`` 仅用于测试注入；生产调用应省略，以使用 ``secrets``。
    随机标量 α、b1、b2 不从零采样，避免退化密钥。
    """
    alpha = random_nonzero_scalar(rng)
    b1 = random_nonzero_scalar(rng)
    b2 = random_nonzero_scalar(rng)
    g1 = g1_generator()
    g2 = g2_generator()
    public_key = PublicKey(
        g2_b1=g2 * b1,
        g2_b2=g2 * b2,
        egg_alpha=pairing(g1, g2).pow(alpha),
    )
    master_secret_key = MasterSecretKey(alpha=alpha, b1=b1, b2=b2)
    return public_key, master_secret_key


def keygen(
    public_key: PublicKey,
    master_secret_key: MasterSecretKey,
    policy: AccessPolicy | PolicyNode,
    *,
    rng: RandomBelow | None = None,
) -> SecretKey:
    """KeyGen(pk, msk, A)：为访问策略 A 生成接收者密钥。

    ``policy`` 可以是已构造的 :class:`AccessPolicy`，也可以是单调布尔公式
    节点；后者会按 Lewko-Waters 方法转换成 MSP。首版策略不支持属性重复。
    """
    _validate_keypair(public_key, master_secret_key)
    if isinstance(policy, PolicyNode):
        access_policy = AccessPolicy.from_formula(policy)
    elif isinstance(policy, AccessPolicy):
        access_policy = policy
    else:
        raise InvalidPolicyError("policy 必须是 AccessPolicy 或 PolicyNode。")

    row_count = access_policy.row_count
    ncols = access_policy.ncols
    r = random_nonzero_scalar(rng)
    v = tuple(random_scalar(rng) for _ in range(ncols - 1))
    sharing = (master_secret_key.alpha,) + v

    g1 = g1_generator()
    inv_b1 = ~master_secret_key.b1
    inv_b2 = ~master_secret_key.b2

    sk1 = g2_generator() * r
    sk2_rows: list[G1] = []
    sk3_rows: list[G1] = []
    sk4_rows: list[G1] = []

    for row, attribute in zip(access_policy.matrix, access_policy.attributes):
        share_exponent = 0
        for coefficient, scalar_value in zip(row, sharing):
            if coefficient:
                share_exponent = (
                    share_exponent + coefficient * scalar_to_int(scalar_value)
                ) % ORDER
        h = attribute_hash(attribute)
        h_zero = attribute_hash_zero(attribute)
        h_one = attribute_hash_one(attribute)
        # 图 4：sk2,i = g1^(M_i (α||v)^T) · H(π(i))^(-r)
        sk2 = g1 * Fr(share_exponent) + (h * r).neg()
        # 图 4：sk3,i = H(0||π(i))^(r/b1)；sk4,i = H(1||π(i))^(r/b2)
        sk3 = h_zero * (r * inv_b1)
        sk4 = h_one * (r * inv_b2)
        sk2_rows.append(sk2)
        sk3_rows.append(sk3)
        sk4_rows.append(sk4)

    if len(sk2_rows) != row_count:  # pragma: no cover - 结构性防御
        raise InvalidPolicyError("MSP 行数不一致。")
    return SecretKey(
        policy=access_policy,
        sk1=sk1,
        sk2=tuple(sk2_rows),
        sk3=tuple(sk3_rows),
        sk4=tuple(sk4_rows),
    )


def encrypt(
    public_key: PublicKey,
    attributes: Iterable[Attribute],
    message: GT,
    *,
    rng: RandomBelow | None = None,
) -> Ciphertext:
    """Enc(pk, S, msg)：用属性集合 S 加密 GT 消息 msg。"""
    _validate_public_key(public_key)
    attr_tuple = _validate_attribute_sequence(attributes)
    _validate_message(message)
    s1, s2, s = _sample_encryption_scalars(rng)

    ct1_rows: list[G1] = []
    for attribute in attr_tuple:
        h = attribute_hash(attribute)
        h_zero = attribute_hash_zero(attribute)
        h_one = attribute_hash_one(attribute)
        # 图 4：ct1,i = H(u_i)^s · H(0||u_i)^s1 · H(1||u_i)^s2
        ct1_rows.append(h * s + h_zero * s1 + h_one * s2)

    g2 = g2_generator()
    ct2 = g2 * s
    ct3 = public_key.g2_b1 * s1
    ct4 = public_key.g2_b2 * s2
    ct5 = public_key.egg_alpha.pow(s) * message
    return Ciphertext(
        attributes=attr_tuple,
        ct1=tuple(ct1_rows),
        ct2=ct2,
        ct3=ct3,
        ct4=ct4,
        ct5=ct5,
    )


def _decrypt_row_components(
    secret_key: SecretKey,
    ct1_by_row: Mapping[int, G1],
    *,
    ct2: G2,
    ct3: G2,
    ct4: G2,
    ct5: GT,
) -> GT:
    """按显式策略行选择做图 4 解密。

    ``ct1_by_row`` 把密钥策略行号映射到与该行配对使用的 ct1 分量。调用方
    负责保证分组元素来自当前密文；本函数验证行号、类型并求解重建系数。
    """
    _validate_secret_key(secret_key)
    for name, value, expected in (
        ("ct2", ct2, G2),
        ("ct3", ct3, G2),
        ("ct4", ct4, G2),
        ("ct5", ct5, GT),
    ):
        if not isinstance(value, expected):
            raise ABEValidationError(f"密文 {name} 类型错误。")
    row_items = tuple(ct1_by_row.items())
    if not row_items:
        raise PolicyNotSatisfiedError("密文属性集合不满足密钥访问策略。")
    row_count = secret_key.policy.row_count
    seen_rows: set[int] = set()
    for row_index, element in row_items:
        if (
            not isinstance(row_index, int)
            or isinstance(row_index, bool)
            or row_index < 0
            or row_index >= row_count
        ):
            raise ABEValidationError("解密所用的策略行号越界。")
        if row_index in seen_rows:
            raise ABEValidationError("解密所用的策略行号不能重复。")
        seen_rows.add(row_index)
        if not isinstance(element, G1):
            raise ABEValidationError("解密所用的 ct1 分量必须是 G1 元素。")

    coefficients = secret_key.policy.coefficients_for_rows(
        tuple(row_index for row_index, _ in row_items)
    )
    if coefficients is None:
        raise PolicyNotSatisfiedError("密文属性集合不满足密钥访问策略。")

    prod_ct1 = G1()
    prod_sk2 = G1()
    prod_sk3 = G1()
    prod_sk4 = G1()
    for row_index, gamma in coefficients:
        prod_ct1 = prod_ct1 + ct1_by_row[row_index] * gamma
        prod_sk2 = prod_sk2 + secret_key.sk2[row_index] * gamma
        prod_sk3 = prod_sk3 + secret_key.sk3[row_index] * gamma
        prod_sk4 = prod_sk4 + secret_key.sk4[row_index] * gamma

    d1 = pairing(prod_ct1, secret_key.sk1)
    d2 = pairing(prod_sk2, ct2)
    d3 = pairing(prod_sk3, ct3)
    d4 = pairing(prod_sk4, ct4)
    message = ct5 * d3 * d4 / (d1 * d2)
    if gt_is_zero(message):  # pragma: no cover - 仅在非法输入/损坏密文时出现
        raise DecryptionError("解密得到非法 GT 元素。")
    return message


def decrypt(ciphertext: Ciphertext, secret_key: SecretKey) -> GT:
    """Dec(ct, sk)：若密文属性满足密钥策略则返回 GT 消息。

    不满足策略时抛出 :class:`PolicyNotSatisfiedError`。ABE 本身不认证消息；
    如果输入的是被篡改但仍为合法群元素的密文，结果可能是一个错误 GT 元素
    而不是异常。混合加密层使用 AEAD 加密清单和文件块来统一检测这种错误。
    """
    _validate_ciphertext(ciphertext)
    _validate_secret_key(secret_key)

    ct1_by_attribute = dict(zip(ciphertext.attributes, ciphertext.ct1))
    ct1_by_row = {
        row_index: ct1_by_attribute[attribute]
        for row_index, attribute in enumerate(secret_key.policy.attributes)
        if attribute in ct1_by_attribute
    }
    return _decrypt_row_components(
        secret_key,
        ct1_by_row,
        ct2=ciphertext.ct2,
        ct3=ciphertext.ct3,
        ct4=ciphertext.ct4,
        ct5=ciphertext.ct5,
    )


def decrypt_with_selected_rows(
    secret_key: SecretKey,
    selected_rows: Sequence[int],
    blocks: CiphertextBlocks,
) -> GT:
    """按 A2BE 分支选择解密。

    ``selected_rows[k]`` 必须与 ``blocks.ct1[k]`` 对应。接收者不知道受限
    属性具体值时，按公开的受限属性名称选择自己的 ``own`` 行或内部
    ``ANY`` 行，再调用本函数；属性值不匹配时得到错误 GT，由混合加密的
    AEAD 统一检测，而不是在公共通道暴露具体失败原因。
    """
    _validate_secret_key(secret_key)
    if not isinstance(blocks, CiphertextBlocks):
        raise ABEValidationError("密文分量必须是 CiphertextBlocks。")
    if not isinstance(blocks.ct1, tuple):
        raise ABEValidationError("密文 ct1 必须是 tuple。")
    if any(not isinstance(value, G1) for value in blocks.ct1):
        raise ABEValidationError("密文 ct1 必须全部是 G1 元素。")
    for name, value, expected in (
        ("ct2", blocks.ct2, G2),
        ("ct3", blocks.ct3, G2),
        ("ct4", blocks.ct4, G2),
        ("ct5", blocks.ct5, GT),
    ):
        if not isinstance(value, expected):
            raise ABEValidationError(f"密文 {name} 类型错误。")

    rows = tuple(selected_rows)
    if len(rows) != len(blocks.ct1):
        raise ABEValidationError("选中的策略行数与密文 ct1 分量数不一致。")
    if any(
        not isinstance(row, int) or isinstance(row, bool) or row < 0
        for row in rows
    ):
        raise ABEValidationError("选中的策略行号必须是非负整数。")
    if len(set(rows)) != len(rows):
        raise ABEValidationError("选中的策略行不能重复。")

    return _decrypt_row_components(
        secret_key,
        {row: element for row, element in zip(rows, blocks.ct1)},
        ct2=blocks.ct2,
        ct3=blocks.ct3,
        ct4=blocks.ct4,
        ct5=blocks.ct5,
    )


__all__ = [
    "SUITE_ID",
    "PublicKey",
    "MasterSecretKey",
    "SecretKey",
    "Ciphertext",
    "CiphertextBlocks",
    "attribute_hash",
    "attribute_hash_zero",
    "attribute_hash_one",
    "public_key_fingerprint",
    "setup",
    "keygen",
    "encrypt",
    "decrypt",
    "decrypt_with_selected_rows",
]
