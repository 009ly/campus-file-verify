"""用 Pillow 抓取屏幕矩形区域的开发辅助脚本。

这不是应用的运行依赖；截图生成时才需要 Pillow。可由带 Pillow 的 Python
运行，也可被 ``capture_abe_screenshots.py`` 以子进程方式调用。
"""

from __future__ import annotations

import argparse
from pathlib import Path

from PIL import ImageGrab


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--x", type=int, required=True)
    parser.add_argument("--y", type=int, required=True)
    parser.add_argument("--width", type=int, required=True)
    parser.add_argument("--height", type=int, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.width <= 0 or args.height <= 0:
        raise SystemExit("width/height 必须为正")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    image = ImageGrab.grab(
        bbox=(
            args.x,
            args.y,
            args.x + args.width,
            args.y + args.height,
        )
    )
    image.save(args.output, format="PNG")
    print(args.output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
