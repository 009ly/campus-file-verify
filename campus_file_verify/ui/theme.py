"""StyleKit sidebar-fixed 在 Tk/ttk 中使用的本地设计令牌和控件样式。"""

from __future__ import annotations

import math
import tkinter as tk
from tkinter import TclError, font as tkfont, ttk

HEADER = INK = "#1e293b"
HEADER_MUTED = "#bdc1c6"
RAIL_HOVER = "#2c3647"      # 6% 白色混合
RAIL_SELECTED = "#353e4f"   # 10% 白色混合
RAIL_DIVIDER = "#303a4b"
ACCENT = "#3b82f6"
BG = "#f8fafc"
CARD = "#ffffff"
MUTED = "#64748b"
BORDER = "#e4e4e7"
NEUTRAL_BG = "#f1f5f9"
STRIPE = "#f8fafc"
STATUS_GREEN = "#10b981"
ALERT_RED = "#ef4444"
OK_BG = "#ecfdf5"
OK_FG = "#047857"
BAD_BG = "#fef2f2"
BAD_FG = "#b91c1c"
WARN_BG = "#fffbeb"
WARN_FG = "#92400e"
SELECTION = "#eaf2fe"

RAIL_WIDTH = 240
RAIL_COLLAPSED_WIDTH = 64
NAV_HEIGHT = 40
TOOLBAR_HEIGHT = 56
CARD_PADDING = 24
CARD_RADIUS = 12
CONTROL_RADIUS = 8
CONTENT_WIDTH = 1200
PAGE_PADDING = 24
COMPACT_BREAKPOINT = 1024
DRAWER_BREAKPOINT = 768

_FONT_CANDIDATES = (
    "Microsoft YaHei UI",
    "Microsoft YaHei",
    "PingFang SC",
    "Noto Sans CJK SC",
    "Source Han Sans SC",
    "Segoe UI",
    "SimHei",
)


def dp(widget: tk.Misc, pixels: int | float) -> int:
    """将 96 DPI 的设计像素转换为当前 Tk 屏幕像素。"""
    return max(1, round(pixels * widget.winfo_fpixels("1i") / 96)) if pixels else 0


def pick_font_family(root: tk.Misc) -> str:
    """优先使用系统中文字体，保证中文文件名、提示及英数字混排。"""
    available = set(tkfont.families(root))
    for family in _FONT_CANDIDATES:
        if family in available:
            return family
    return str(tkfont.nametofont("TkDefaultFont", root=root).actual("family"))


def font(root: tk.Misc, size: int = 14, *, bold: bool = False) -> tuple:
    return (pick_font_family(root), -dp(root, size), "bold" if bold else "normal")


def size_window(
    window: tk.Tk | tk.Toplevel,
    preferred: tuple[int, int],
    minimum: tuple[int, int],
    *,
    parent: tk.Misc | None = None,
) -> None:
    """按系统 DPI 设置尺寸，限制在可用屏幕范围内。"""
    width = min(dp(window, preferred[0]), window.winfo_screenwidth() - 24)
    height = min(dp(window, preferred[1]), window.winfo_screenheight() - 78)
    window.minsize(
        min(width, dp(window, minimum[0])),
        min(height, dp(window, minimum[1])),
    )
    geometry = f"{width}x{height}"
    if parent is not None:
        parent.update_idletasks()
        px, py = parent.winfo_rootx(), parent.winfo_rooty()
        x = px + (parent.winfo_width() - width) // 2
        y = py + (parent.winfo_height() - height) // 3
        if 0 <= px < window.winfo_screenwidth():
            x = max(0, min(x, window.winfo_screenwidth() - width - 12))
        if 0 <= py < window.winfo_screenheight():
            y = max(0, min(y, window.winfo_screenheight() - height - 58))
        geometry += f"+{x}+{y}"
    window.geometry(geometry)


def _rounded_image(
    root: tk.Misc, radius: int, fill: str, border: str | None = None,
    *, shadow: bool = False, focus: bool = False,
) -> tk.PhotoImage:
    """为 ttk 的九宫格图像元素绘制可缩放、透明圆角的本地表面。"""
    r = dp(root, radius)
    edge = dp(root, 1)
    halo = dp(root, 2) if focus else 0
    bottom = dp(root, 2) if shadow else 0
    size = 2 * r + 2 * halo + 2 * edge + dp(root, 6)
    image = tk.PhotoImage(master=root, width=size, height=size + bottom)

    def rectangle(color: str, x: int, y: int, width: int, height: int, corner: int) -> None:
        corner = min(corner, width // 2, height // 2)
        for row in range(height):
            offset = min(row, height - 1 - row)
            inset = 0
            if offset < corner:
                distance = corner - offset - 0.5
                inset = max(0, math.ceil(corner - math.sqrt(max(0, corner ** 2 - distance ** 2))))
            image.put(color, to=(x + inset, y + row, x + width - inset, y + row + 1))

    outer = size - 2 * halo
    if shadow:
        rectangle("#eef1f5", 0, bottom, size, size, r)
    if focus:
        rectangle("#d8e7fe", 0, 0, size, size, r + halo)
    if border:
        rectangle(border, halo, halo, outer, outer, r)
        rectangle(fill, halo + edge, halo + edge, outer - 2 * edge, outer - 2 * edge, max(1, r - edge))
    else:
        rectangle(fill, halo, halo, outer, outer, r)
    return image


def _install_surface_elements(root: tk.Misc, style: ttk.Style) -> None:
    """保留 ttk 的输入、焦点和键盘语义，只替换表面绘制元素。"""
    owner = root.winfo_toplevel()._root()
    if not hasattr(owner, "_stylekit_images"):
        owner._stylekit_images = {}
    images = owner._stylekit_images
    suffix = str(dp(root, 96))

    def element(name: str, radius: int, normal: tuple, *states: tuple) -> str:
        element_name = name + suffix
        if element_name not in images:
            default = _rounded_image(root, radius, *normal)
            options = []
            retained = [default]
            for state, colors, flags in states:
                picture = _rounded_image(root, radius, *colors, **flags)
                retained.append(picture)
                options.append((state, picture))
            # 保留可拉伸中心：零宽/负宽中心在部分缩放下会触发 ttk 布局循环。
            slice_size = dp(root, radius)
            style.element_create(element_name, "image", default, *options,
                                 border=slice_size, padding=(dp(root, radius), dp(root, 1)),
                                 sticky="nsew")
            images[element_name] = retained
        return element_name

    def button_layout(name: str, surface: str) -> None:
        style.layout(name, [(surface, {"sticky": "nsew", "children": [
            ("Button.padding", {"sticky": "nsew", "children": [
                ("Button.label", {"sticky": "nsew"})
            ]})
        ]})])

    secondary = element(
        "CFV.secondary", CONTROL_RADIUS, (CARD, BORDER),
        ("disabled", (NEUTRAL_BG, BORDER), {}),
        ("focus", (CARD, ACCENT), {"focus": True}),
        ("pressed", (SELECTION, ACCENT), {}),
        ("active", (NEUTRAL_BG, BORDER), {}),
    )
    primary = element(
        "CFV.primary", CONTROL_RADIUS, (INK, INK),
        ("disabled", ("#e2e8f0", BORDER), {}),
        ("focus", (INK, ACCENT), {"focus": True}),
        ("pressed", ("#0f172a", "#0f172a"), {}),
        ("active", ("#334155", "#334155"), {}),
    )
    navigation = element(
        "CFV.navigation", CONTROL_RADIUS, (INK, None),
        ("disabled", (INK, None), {}),
        ("focus", (RAIL_SELECTED, ACCENT), {}),
        ("selected", (RAIL_SELECTED, None), {}),
        ("pressed", (RAIL_SELECTED, None), {}),
        ("active", (RAIL_HOVER, None), {}),
    )
    button_layout("TButton", secondary)
    button_layout("Primary.TButton", primary)
    button_layout("Navigation.TButton", navigation)

    field = element(
        "CFV.field", CONTROL_RADIUS, (CARD, BORDER),
        ("disabled", (NEUTRAL_BG, BORDER), {}),
        ("focus", (CARD, ACCENT), {"focus": True}),
        ("readonly", (BG, BORDER), {}),
    )
    search = element(
        "CFV.search", CONTROL_RADIUS, (BG, BORDER),
        ("focus", (BG, ACCENT), {"focus": True}),
    )

    def entry_layout(name: str, surface: str) -> None:
        style.layout(name, [(surface, {"sticky": "nsew", "children": [
            ("Entry.padding", {"sticky": "nsew", "children": [
                ("Entry.textarea", {"sticky": "nsew"})
            ]})
        ]})])

    entry_layout("TEntry", field)
    entry_layout("Search.TEntry", search)
    style.layout("TCombobox", [
        ("Combobox.downarrow", {"side": "right", "sticky": "ns"}),
        (field, {"sticky": "nsew", "children": [
            ("Combobox.padding", {"sticky": "nsew", "children": [
                ("Combobox.textarea", {"sticky": "nsew"})
            ]})
        ]}),
    ])
    # 一层柔和投影和明确边界。原生表单在交互时保持位置稳定。
    panel_name = "CFV.panel" + suffix
    if panel_name not in images:
        panel = _rounded_image(root, CARD_RADIUS, CARD, BORDER, shadow=True)
        style.element_create(panel_name, "image", panel,
                             border=dp(root, CARD_RADIUS),
                             padding=(dp(root, 2), dp(root, 2)), sticky="nsew")
        images[panel_name] = [panel]
    style.layout("Panel.TFrame", [(panel_name, {"sticky": "nsew"})])
    style.layout("TLabelframe", [(panel_name, {"sticky": "nsew"})])


def setup_styles(root: tk.Misc) -> str:
    """统一所有窗口的 StyleKit 色彩、字号、圆角和交互状态。"""
    family = pick_font_family(root)
    body_font = (family, -dp(root, 14))
    small_font = (family, -dp(root, 12))
    style = ttk.Style(root)
    try:
        style.theme_use("clam")
    except TclError:
        pass

    style.configure(".", background=BG, foreground=INK, font=body_font)
    style.configure("TFrame", background=BG)
    style.configure("Card.TFrame", background=CARD)
    style.configure("Panel.TFrame", background=CARD)
    style.configure("Toolbar.TFrame", background=CARD)
    style.configure("TLabel", background=BG, foreground=INK, font=body_font)
    style.configure("Muted.TLabel", foreground=MUTED, font=small_font)
    style.configure("StatusBar.TLabel", foreground=MUTED, font=small_font)
    style.configure("Toolbar.TLabel", background=CARD, foreground=MUTED, font=(family, -dp(root, 13)))
    style.configure("PageTitle.TLabel", foreground=INK, font=(family, -dp(root, 28), "bold"))
    style.configure("DialogTitle.TLabel", foreground=INK, font=(family, -dp(root, 20), "bold"))
    style.configure("DialogMeta.TLabel", foreground=MUTED, font=body_font)
    style.configure("Card.TLabel", background=CARD, foreground=INK)
    style.configure("Muted.Card.TLabel", background=CARD, foreground=MUTED, font=small_font)
    style.configure("Section.Card.TLabel", foreground=INK, font=(family, -dp(root, 20), "bold"))
    style.configure("TSeparator", background=BORDER)

    style.configure("TLabelframe", background=CARD, padding=dp(root, CARD_PADDING))
    style.configure("TLabelframe.Label", background=CARD, foreground=INK,
                    font=(family, -dp(root, 16), "bold"))

    for name in ("TEntry", "TCombobox"):
        style.configure(
            name, background=CARD, fieldbackground=CARD, foreground=INK,
            padding=(dp(root, 4), dp(root, 6)),
            insertcolor=INK, selectbackground=SELECTION, selectforeground=INK,
        )
        style.map(
            name, fieldbackground=[("disabled", NEUTRAL_BG), ("readonly", BG)],
            background=[("disabled", NEUTRAL_BG), ("readonly", BG)],
            foreground=[("disabled", MUTED), ("readonly", INK)],
        )
    style.configure("Search.TEntry", background=BG, font=(family, -dp(root, 13)),
                    fieldbackground=BG, padding=(dp(root, 8), dp(root, 3)))
    style.configure("Status.TEntry", font=small_font, padding=(dp(root, 4), dp(root, 2)))
    style.configure("Card.TCheckbutton", background=CARD)
    style.map("Card.TCheckbutton", background=[("active", NEUTRAL_BG)])

    style.configure("TButton", background=CARD, foreground=INK, padding=(dp(root, 6), dp(root, 7)),
                    font=body_font, anchor="center")
    style.map("TButton", foreground=[("disabled", MUTED)],
              background=[("disabled", NEUTRAL_BG), ("pressed", SELECTION), ("active", NEUTRAL_BG)])
    style.configure("Primary.TButton", background=INK, foreground=CARD,
                    font=(family, -dp(root, 14), "bold"))
    style.map("Primary.TButton", foreground=[("disabled", MUTED)],
              background=[("disabled", "#e2e8f0"), ("pressed", "#0f172a"),
                          ("active", "#334155")])
    style.configure("Navigation.TButton", background=INK, foreground=HEADER_MUTED, anchor="w",
                    padding=(dp(root, 4), 0), font=body_font)
    style.map("Navigation.TButton", foreground=[
        ("disabled", "#7e8998"), ("selected", CARD), ("active", CARD),
    ], background=[("disabled", INK), ("selected", RAIL_SELECTED),
                   ("pressed", RAIL_SELECTED), ("active", RAIL_HOVER)])
    style.configure("Collapsed.Navigation.TButton", anchor="center")
    style.configure("Icon.TButton", padding=(0, 0), anchor="center")

    line_height = tkfont.Font(root=root, font=body_font).metrics("linespace")
    style.configure("Treeview", background=CARD, fieldbackground=CARD, foreground=INK,
                    borderwidth=0, rowheight=max(dp(root, 34), line_height + dp(root, 8)),
                    font=body_font)
    style.map("Treeview", background=[("selected", SELECTION)], foreground=[("selected", INK)])
    style.configure("Treeview.Heading", background=BG, foreground=MUTED, relief="flat",
                    bordercolor=BORDER, padding=(dp(root, 8), dp(root, 8)), font=small_font)
    style.map("Treeview.Heading", background=[("active", SELECTION)])

    style.configure("TNotebook", background=BG, borderwidth=0, tabmargins=0)
    style.layout("Content.TNotebook.Tab", [])
    style.configure("Content.TNotebook", background=BG, borderwidth=0, tabmargins=0, padding=0)
    for direction in ("Horizontal", "Vertical"):
        style.configure(f"{direction}.TScrollbar", background="#cbd5e1", troughcolor=BG,
                        lightcolor=BG, darkcolor=BG, bordercolor=BG, arrowcolor=MUTED,
                        arrowsize=dp(root, 11), gripcount=0)
        style.map(f"{direction}.TScrollbar", background=[("active", "#94a3b8")])
    style.configure("Horizontal.TProgressbar", background=ACCENT, troughcolor=BORDER,
                    bordercolor=BORDER, lightcolor=ACCENT, darkcolor=ACCENT, thickness=dp(root, 6))
    _install_surface_elements(root, style)
    tkfont.nametofont("TkDefaultFont", root=root).configure(family=family, size=-dp(root, 14))
    root.option_add("*TCombobox*Listbox.font", body_font)
    root.option_add("*TCombobox*Listbox.selectBackground", SELECTION)
    root.option_add("*TCombobox*Listbox.selectForeground", INK)
    return family
