"""生成 ABE 界面演示截图（开发辅助脚本）。

使用演示数据 ``demo-data/aa`` 打开主窗口和 ABE 窗口，设置 AA、发送者、
接收者页签的演示状态后，通过一个带 Pillow 的 Python 进程抓取窗口外框。
应用本身不依赖 Pillow；如果不重新生成截图，可忽略本脚本。

示例::

    python scripts/prepare_abe_demo.py
    python scripts/capture_abe_screenshots.py \
        --capture-python C:\\path\\to\\python-with-pillow.exe
"""

from __future__ import annotations

import argparse
import ctypes
import subprocess
import sys
import time
import tkinter as tk
from ctypes import wintypes
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from campus_file_verify.__main__ import _enable_windows_dpi_awareness
from campus_file_verify.bootstrap import build_application
from campus_file_verify.config import AppPaths
from campus_file_verify.ui.abe_window import AbeWindow
from campus_file_verify.ui.main_window import MainWindow

CONDITION_FOR_PREVIEW = {
    "学校": "JNU",
    "学院": "计算机学院",
    "培养阶段": "研究生",
    "专业": None,
}


class _Rect(ctypes.Structure):
    _fields_ = [
        ("left", ctypes.c_long),
        ("top", ctypes.c_long),
        ("right", ctypes.c_long),
        ("bottom", ctypes.c_long),
    ]


def _window_rect(window: tk.Misc) -> tuple[int, int, int, int]:
    """返回含标题栏/边框的屏幕外框；失败时返回客户区。"""
    try:
        frame = window.wm_frame()
        hwnd = int(frame, 16)
        rect = _Rect()
        if ctypes.windll.user32.GetWindowRect(hwnd, ctypes.byref(rect)):
            return (
                rect.left,
                rect.top,
                rect.right - rect.left,
                rect.bottom - rect.top,
            )
    except Exception:
        pass
    return (
        window.winfo_rootx(),
        window.winfo_rooty(),
        window.winfo_width(),
        window.winfo_height(),
    )


def _capture(
    capture_python: str,
    output: Path,
    window: tk.Misc,
    root: tk.Tk,
) -> None:
    root.update_idletasks()
    root.update()
    time.sleep(0.35)
    x, y, width, height = _window_rect(window)
    helper = Path(__file__).resolve().with_name("capture_rect.py")
    subprocess.run(
        [
            capture_python,
            str(helper),
            "--x",
            str(x),
            "--y",
            str(y),
            "--width",
            str(width),
            "--height",
            str(height),
            "--output",
            str(output),
        ],
        check=True,
    )
    time.sleep(0.15)


def _wait_idle(root: tk.Tk, window: AbeWindow, timeout: float = 60.0) -> None:
    deadline = time.monotonic() + timeout
    while window._busy and time.monotonic() < deadline:
        root.update()
        time.sleep(0.02)
    if window._busy:
        raise RuntimeError(f"操作超时：{window.status_var.get()}")
    root.update()


def _wait_main_idle(root: tk.Tk, window, timeout: float = 60.0) -> None:
    deadline = time.monotonic() + timeout
    while window._busy and time.monotonic() < deadline:
        root.update()
        time.sleep(0.02)
    if window._busy:
        raise RuntimeError(f"主窗口后台操作超时：{window.status_var.get()}")
    root.update()


def _render_ready(root: tk.Tk, window: tk.Misc) -> None:
    window.update_idletasks()
    root.update_idletasks()
    root.update()
    time.sleep(0.25)


def _tab_canvas(notebook: tk.Widget, index: int) -> tk.Canvas | None:
    page = notebook.nametowidget(notebook.tabs()[index])
    for child in page.winfo_children():
        if isinstance(child, tk.Canvas):
            return child
    return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="生成 ABE 界面截图")
    parser.add_argument(
        "--capture-python",
        required=True,
        help="带 Pillow 的 Python 解释器路径",
    )
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=PROJECT_ROOT / "demo-data" / "aa",
        help="演示 AA 数据目录",
    )
    parser.add_argument(
        "--distribution-dir",
        type=Path,
        default=PROJECT_ROOT / "demo-data" / "distribution",
        help="演示分发目录",
    )
    parser.add_argument(
        "--key-file",
        type=Path,
        default=PROJECT_ROOT / "demo-data" / "keys" / "A.cfvakey",
        help="用于展示领取页的 A 密钥文件",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=PROJECT_ROOT / "docs" / "screenshots",
        help="截图输出目录",
    )
    args = parser.parse_args(argv)

    _enable_windows_dpi_awareness()
    paths = AppPaths(args.data_dir, distribution_dir=args.distribution_dir)
    application = build_application(paths)

    # 截图时不让模态消息框阻塞脚本。
    import tkinter.messagebox as messagebox

    messagebox.showinfo = lambda *a, **k: None  # type: ignore[assignment]
    messagebox.showwarning = lambda *a, **k: None  # type: ignore[assignment]
    messagebox.showerror = lambda *a, **k: None  # type: ignore[assignment]
    messagebox.askyesno = lambda *a, **k: True  # type: ignore[assignment]

    root = tk.Tk()
    root.geometry("1600x850+40+40")
    main_window = MainWindow(root, application)
    main_window.root.geometry("1600x850+40+40")
    _render_ready(root, root)

    records = main_window.tree.get_children()
    if records:
        main_window.tree.selection_set(records[0])
        main_window._on_tree_select()
        main_window._verify_selected_file()
        _wait_main_idle(root, main_window)
        _render_ready(root, root)

    main_window._open_abe()
    abe = main_window._abe_window
    assert abe is not None
    abe.top.geometry("1280x1200+80+40")
    abe.top.attributes("-topmost", True)
    abe.top.lift()
    abe.top.focus_force()
    _render_ready(root, abe.top)

    # AA：展示已初始化、参数指纹和三条签发记录。
    abe.notebook.select(0)
    _render_ready(root, abe.top)
    _capture(
        args.capture_python,
        args.output_dir / "01-authority.png",
        abe.top,
        root,
    )
    authority_canvas = _tab_canvas(abe.notebook, 0)
    if authority_canvas is not None:
        authority_canvas.yview_moveto(1.0)
        _render_ready(root, abe.top)
        _capture(
            args.capture_python,
            args.output_dir / "01b-authority-issued.png",
            abe.top,
            root,
        )

    abe.top.geometry("1280x1000+80+40")
    _render_ready(root, abe.top)

    # 发送者：选择演示文件和发送条件，显示仅公开名称的预览。
    course_file = PROJECT_ROOT / "demo-data" / "files" / "课程定稿.txt"
    abe._sender_file_path = course_file
    abe.sender_file_var.set(str(course_file))
    for name, var in abe._sender_condition_vars:
        var.set(
            abe._sender_unrestricted_label
            if CONDITION_FOR_PREVIEW.get(name) is None
            else CONDITION_FOR_PREVIEW[name]
        )
    abe._update_sender_preview()
    abe.notebook.select(1)
    _render_ready(root, abe.top)
    _capture(
        args.capture_python,
        args.output_dir / "02-sender.png",
        abe.top,
        root,
    )

    # 接收者：解锁 A 密钥、刷新公开列表并选中一个密文包。
    abe._recipient_key_file_path = args.key_file
    abe.recipient_key_file_var.set(str(args.key_file))
    abe.recipient_key_password_var.set("demo-a-key-2026")
    abe._import_recipient_key()
    _wait_idle(root, abe)
    abe._refresh_packages()
    _wait_idle(root, abe)
    items = abe.package_tree.get_children()
    if items:
        abe.package_tree.selection_set(items[0])
        abe._on_package_select()
    abe.notebook.select(2)
    _render_ready(root, abe.top)
    _capture(
        args.capture_python,
        args.output_dir / "03-recipient-list.png",
        abe.top,
        root,
    )

    # 设置/帮助页：公钥指纹、导出/备份按钮和已知限制。
    abe.notebook.select(len(abe.notebook.tabs()) - 1)
    _render_ready(root, abe.top)
    _capture(
        args.capture_python,
        args.output_dir / "04-settings.png",
        abe.top,
        root,
    )

    # 主窗口：原有登记/核对流程与 ABE 入口按钮。
    abe._on_close()
    main_window._abe_window = None
    main_window.root.attributes("-topmost", True)
    main_window.root.lift()
    _render_ready(root, main_window.root)
    _capture(
        args.capture_python,
        args.output_dir / "00-main-window.png",
        main_window.root,
        root,
    )

    root.destroy()
    print(f"截图输出：{args.output_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
