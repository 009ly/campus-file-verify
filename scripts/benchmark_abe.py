"""ABE 安全分发性能基准（计划 §7.7）。

在目标 Windows 机器上测量：
- 图 4 Setup / KeyGen / Enc / Dec（4 个属性维度、8 行接收者策略）；
- A2BE 适配分支解密；
- 10 MiB 文件的服务层发布/解密（含 ABE、HKDF、AES-GCM、审计与文件 I/O）；
- 可选：100 MiB 文件纯流式处理的 Python 峰值内存（tracemalloc）。

每个计时指标至少运行 5 次并取中位数。结果可保存为 JSON，供测试报告引用。
"""

from __future__ import annotations

import argparse
import gc
import importlib.metadata
import json
import os
import platform
import statistics
import sys
import tempfile
import time
import tracemalloc
from datetime import datetime
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from campus_file_verify import __version__ as app_version
from campus_file_verify.abe import hybrid, keyfiles, kpabe
from campus_file_verify.abe.adaptation import (
    RecipientKey,
    build_recipient_policy,
    decrypt_recipient_blocks,
)
from campus_file_verify.abe.authority import AbeAuthority
from campus_file_verify.abe.pairing import random_gt
from campus_file_verify.abe.schema import Attribute, AttributeSchema, SenderCondition
from campus_file_verify.abe.service import AbeService
from campus_file_verify.abe.store import AbeStore
from campus_file_verify.config import AppPaths

A_ATTRIBUTES = {
    "学校": "JNU",
    "学院": "计算机学院",
    "培养阶段": "研究生",
    "专业": "密码学",
}
CONDITION_GRADUATE = {
    "学校": "JNU",
    "学院": "计算机学院",
    "培养阶段": "研究生",
    "专业": None,
}
TEN_MIB = 10 * 1024 * 1024
MEMORY_TARGET_MIB = 64.0

ABE_TARGETS = {
    "setup": 0.5,
    "keygen": 0.2,
    "encrypt": 0.2,
    "decrypt": 0.2,
}
SERVICE_TARGETS = {
    "publish": 1.5,
    "decrypt": 1.5,
}


def _median(values: list[float]) -> float:
    return float(statistics.median(values))


def _mib(value: int) -> float:
    return round(value / (1024 * 1024), 3)


def _build_abe_fixture(iterations: int) -> dict[str, object]:
    schema = AttributeSchema.default()
    attributes = tuple(
        Attribute(name, value) for name, value in A_ATTRIBUTES.items()
    )
    recipient_policy = build_recipient_policy(schema, A_ATTRIBUTES)
    message = random_gt()

    # 预热：避免把一次性的模块初始化算入第一个样本。
    warm_pk, warm_msk = kpabe.setup()
    warm_key = kpabe.keygen(warm_pk, warm_msk, recipient_policy.policy)
    warm_ct = kpabe.encrypt(warm_pk, attributes, message)
    kpabe.decrypt(warm_ct, warm_key)

    setup_times: list[float] = []
    keygen_times: list[float] = []
    encrypt_times: list[float] = []
    decrypt_times: list[float] = []
    adaptation_times: list[float] = []

    public_key = None
    secret_key = None
    ciphertext = None
    for _ in range(iterations):
        started = time.perf_counter()
        public_key, master_secret_key = kpabe.setup()
        setup_times.append(time.perf_counter() - started)
        assert public_key is not None

        started = time.perf_counter()
        secret_key = kpabe.keygen(
            public_key,
            master_secret_key,
            recipient_policy.policy,
        )
        keygen_times.append(time.perf_counter() - started)

        started = time.perf_counter()
        ciphertext = kpabe.encrypt(public_key, attributes, message)
        encrypt_times.append(time.perf_counter() - started)

        started = time.perf_counter()
        recovered = kpabe.decrypt(ciphertext, secret_key)
        decrypt_times.append(time.perf_counter() - started)
        assert recovered == message

    assert public_key is not None and secret_key is not None and ciphertext is not None

    # 实际业务解密使用 A2BE 分支选择路径。
    condition = SenderCondition.from_mapping(schema, A_ATTRIBUTES)
    selection = condition.to_selection(schema)
    selected_ciphertext = kpabe.encrypt(public_key, selection.attributes, message)
    recipient_key = RecipientKey(
        key_id="benchmark-recipient",
        recipient_id="A",
        params_id=kpabe.public_key_fingerprint(public_key),
        recipient_policy=recipient_policy,
        secret_key=secret_key,
    )
    for _ in range(iterations):
        started = time.perf_counter()
        recovered = decrypt_recipient_blocks(
            recipient_key,
            selection.restricted_names,
            selected_ciphertext.blocks,
        )
        adaptation_times.append(time.perf_counter() - started)
        assert recovered == message

    return {
        "setup": setup_times,
        "keygen": keygen_times,
        "encrypt": encrypt_times,
        "decrypt": decrypt_times,
        "decrypt_adaptation": adaptation_times,
        "schema": schema,
        "public_key": public_key,
        "recipient_policy": recipient_policy,
        "message": message,
    }


def _make_file(path: Path, size: int) -> None:
    block = b"ABE-BENCHMARK-0123456789abcdef" * (1024 * 1024 // 32)
    with path.open("wb") as handle:
        remaining = size
        while remaining > 0:
            piece = block[: min(len(block), remaining)]
            handle.write(piece)
            remaining -= len(piece)


def _benchmark_service(iterations: int) -> dict[str, list[float]]:
    with tempfile.TemporaryDirectory(prefix="cfv-abe-benchmark-") as temporary:
        workspace = Path(temporary)
        distribution = workspace / "dist"
        distribution.mkdir()
        source = workspace / "ten-mib.bin"
        _make_file(source, TEN_MIB)

        paths = AppPaths(workspace / "data", distribution_dir=distribution)
        store = AbeStore(paths.abe_db_path)
        store.initialize()
        authority = AbeAuthority(paths, store)
        service = AbeService(paths, store, authority)
        admin_password = "benchmark-admin-password"
        key_password = "benchmark-recipient-password"
        authority.initialize(admin_password, rng=None)
        issued = authority.issue_recipient_key(
            "A",
            A_ATTRIBUTES,
            admin_password,
            key_password,
        )
        recipient_key = keyfiles.load_recipient_key(
            issued.key_file_path,
            key_password,
        )
        context = service.public_context()
        condition = SenderCondition.from_mapping(
            context.schema,
            CONDITION_GRADUATE,
        )

        publish_times: list[float] = []
        decrypt_times: list[float] = []
        packages: list[Path] = []
        for index in range(iterations):
            package_id = (index + 1).to_bytes(16, "big")
            started = time.perf_counter()
            result = service.publish(
                source,
                condition,
                distribution_dir=distribution,
                package_id=package_id,
                created_at="2026-12-20 12:00:00",
            )
            publish_times.append(time.perf_counter() - started)
            packages.append(result.package_path)

        for index, package in enumerate(packages):
            output = workspace / f"decrypted-{index}.bin"
            started = time.perf_counter()
            service.decrypt(package, recipient_key, output)
            decrypt_times.append(time.perf_counter() - started)
            assert output.is_file()
        return {
            "publish": publish_times,
            "decrypt": decrypt_times,
        }


def _benchmark_memory(memory_mib: int) -> dict[str, object]:
    total_bytes = memory_mib * 1024 * 1024
    with tempfile.TemporaryDirectory(prefix="cfv-abe-memory-") as temporary:
        workspace = Path(temporary)
        distribution = workspace / "dist"
        distribution.mkdir()
        source = workspace / f"{memory_mib}-mib.bin"
        _make_file(source, total_bytes)
        paths = AppPaths(workspace / "data", distribution_dir=distribution)
        store = AbeStore(paths.abe_db_path)
        store.initialize()
        authority = AbeAuthority(paths, store)
        service = AbeService(paths, store, authority)
        admin_password = "memory-admin-password"
        key_password = "memory-recipient-password"
        authority.initialize(admin_password)
        issued = authority.issue_recipient_key(
            "A",
            A_ATTRIBUTES,
            admin_password,
            key_password,
        )
        recipient_key = keyfiles.load_recipient_key(
            issued.key_file_path,
            key_password,
        )
        context = service.public_context()
        condition = SenderCondition.from_mapping(
            context.schema,
            CONDITION_GRADUATE,
        )

        gc.collect()
        tracemalloc.start()
        try:
            result = service.publish(
                source,
                condition,
                distribution_dir=distribution,
                package_id=b"\x70" * 16,
                created_at="2026-12-20 12:00:00",
            )
            _current_publish, peak_publish = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()

        output = workspace / "decrypted-memory.bin"
        gc.collect()
        tracemalloc.start()
        try:
            service.decrypt(result.package_path, recipient_key, output)
            _current_decrypt, peak_decrypt = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()

        return {
            "file_mib": memory_mib,
            "padded_mib": round(
                hybrid.plan_file(total_bytes).padded_size / (1024 * 1024),
                3,
            ),
            "package_mib": round(result.package_path.stat().st_size / (1024 * 1024), 3),
            "publish_python_peak_mib": _mib(peak_publish),
            "decrypt_python_peak_mib": _mib(peak_decrypt),
            "target_mib": MEMORY_TARGET_MIB,
        }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="ABE 安全分发性能基准")
    parser.add_argument(
        "--iterations",
        type=int,
        default=5,
        help="每个计时指标的运行次数（至少 5）",
    )
    parser.add_argument(
        "--memory-mib",
        type=int,
        default=100,
        help="内存基准的大文件大小（MiB）",
    )
    parser.add_argument(
        "--skip-memory",
        action="store_true",
        help="跳过 100 MiB 内存基准",
    )
    parser.add_argument(
        "--json",
        type=Path,
        default=None,
        help="将完整结果保存到此 JSON 文件",
    )
    args = parser.parse_args(argv)
    if args.iterations < 5:
        parser.error("计划 §7.7 要求每个指标至少运行 5 次。")
    if args.memory_mib < 1:
        parser.error("--memory-mib 必须为正整数。")

    abe = _build_abe_fixture(args.iterations)
    service_times = _benchmark_service(args.iterations)
    memory = None if args.skip_memory else _benchmark_memory(args.memory_mib)

    results = {
        "generated_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "app_version": app_version,
        "environment": {
            "platform": platform.platform(),
            "python": sys.version.split()[0],
            "processor": platform.processor() or "",
            "cpu_count": os.cpu_count(),
            "cryptography": importlib.metadata.version("cryptography"),
            "mclbn256": importlib.metadata.version("mclbn256"),
            "pytest": importlib.metadata.version("pytest"),
        },
        "iterations": args.iterations,
        "metrics": {
            "abe_setup_seconds": {
                "samples": abe["setup"],
                "median": _median(abe["setup"]),
                "target": ABE_TARGETS["setup"],
            },
            "abe_keygen_seconds": {
                "samples": abe["keygen"],
                "median": _median(abe["keygen"]),
                "target": ABE_TARGETS["keygen"],
            },
            "abe_encrypt_seconds": {
                "samples": abe["encrypt"],
                "median": _median(abe["encrypt"]),
                "target": ABE_TARGETS["encrypt"],
            },
            "abe_decrypt_seconds": {
                "samples": abe["decrypt"],
                "median": _median(abe["decrypt"]),
                "target": ABE_TARGETS["decrypt"],
            },
            "abe_decrypt_adaptation_seconds": {
                "samples": abe["decrypt_adaptation"],
                "median": _median(abe["decrypt_adaptation"]),
                "target": ABE_TARGETS["decrypt"],
            },
            "service_10mib_publish_seconds": {
                "samples": service_times["publish"],
                "median": _median(service_times["publish"]),
                "target": SERVICE_TARGETS["publish"],
            },
            "service_10mib_decrypt_seconds": {
                "samples": service_times["decrypt"],
                "median": _median(service_times["decrypt"]),
                "target": SERVICE_TARGETS["decrypt"],
            },
        },
        "memory": memory,
        "notes": [
            "ABE 原件计时使用默认安全随机源；文件服务计时包含 SQLite 审计与 ABE 封装。",
            "memory 使用 tracemalloc 统计 Python 分配峰值，不包含 native 库工作集。",
            "UI 交互响应由自动化后台线程测试和人工演示共同验证。",
        ],
    }
    if memory is not None:
        results["metrics"]["memory_publish_python_peak_mib"] = {
            "median": memory["publish_python_peak_mib"],
            "target": MEMORY_TARGET_MIB,
        }
        results["metrics"]["memory_decrypt_python_peak_mib"] = {
            "median": memory["decrypt_python_peak_mib"],
            "target": MEMORY_TARGET_MIB,
        }

    if args.json is not None:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(
            json.dumps(results, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

    print(f"ABE 性能基准（{args.iterations} 次/项）")
    print(f"环境：{results['environment']['platform']}")
    print(f"Python：{results['environment']['python']}")
    print(f"处理器：{results['environment']['processor'] or '(unknown)'}")
    print("-" * 64)
    for key, value in results["metrics"].items():
        if "samples" in value:
            print(
                f"{key}: median={value['median']:.6f}s "
                f"target<={value['target']}s"
            )
        else:
            print(
                f"{key}: median={value['median']:.3f}MiB "
                f"target<={value['target']}MiB"
            )
    if memory is not None:
        print(
            "memory 文件 MiB="
            f"{memory['file_mib']} padded={memory['padded_mib']} "
            f"package={memory['package_mib']} "
            f"publish_peak={memory['publish_python_peak_mib']}MiB "
            f"decrypt_peak={memory['decrypt_python_peak_mib']}MiB"
        )
    if args.json is not None:
        print(f"JSON：{args.json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
