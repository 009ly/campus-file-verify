"""界面配色与 ttk 样式。"""

from __future__ import annotations

from tkinter import TclError, font as tkfont, ttk

NAVY = "#14324f"
ACCENT = "#1f6feb"
BG = "#eef2f7"
CARD = "#ffffff"
INK = "#17212b"
MUTED = "#667085"
BORDER = "#d7dee8"
NEUTRAL_BG = "#f4f7fb"
OK_BG = "#e8f6ed"
OK_FG = "#166534"
BAD_BG = "#fdeceb"
BAD_FG = "#b42318"
WARN_BG = "#fff4e5"
WARN_FG = "#9a6700"
SELECTION = "#dceafe"

_FONT_CANDIDATES = (
    "Microsoft YaHei UI",
    "Microsoft YaHei",
    "PingFang SC",
    "Noto Sans CJK SC",
    "Source Han Sans SC",
    "SimHei",
)


def pick_font_family(root) -> str:
    """选择系统可用的中文字体，找不到时沿用 Tk 默认字体。"""
    available = set(tkfont.families(root))
    for family in _FONT_CANDIDATES:
        if family in available:
            return family
    return str(tkfont.nametofont("TkDefaultFont").actual("family"))


def setup_styles(root) -> str:
    """配置全局 ttk 样式并返回选用的字体族。"""
    family = pick_font_family(root)
    style = ttk.Style(root)
    try:
        style.theme_use("clam")
    except TclError:
        pass

    style.configure(".", background=BG, foreground=INK, font=(family, 10))
    style.configure("TFrame", background=BG)
    style.configure("Card.TFrame", background=CARD)
    style.configure("TLabel", background=BG, foreground=INK)
    style.configure("Muted.TLabel", background=BG, foreground=MUTED)
    style.configure("StatusBar.TLabel", background=BG, foreground=MUTED, font=(family, 9))
    style.configure(
        "DialogTitle.TLabel",
        background=BG,
        foreground=NAVY,
        font=(family, 15, "bold"),
    )
    style.configure("DialogMeta.TLabel", background=BG, foreground=MUTED)
    style.configure("Card.TLabel", background=CARD, foreground=INK)
    style.configure("Muted.Card.TLabel", background=CARD, foreground=MUTED)

    style.configure(
        "TLabelframe",
        background=CARD,
        bordercolor=BORDER,
        lightcolor=CARD,
        darkcolor=BORDER,
        relief="solid",
        borderwidth=1,
        padding=(14, 10),
    )
    style.configure(
        "TLabelframe.Label",
        background=CARD,
        foreground=NAVY,
        font=(family, 10, "bold"),
    )

    style.configure(
        "TEntry",
        fieldbackground="#fbfcfe",
        foreground=INK,
        bordercolor=BORDER,
        lightcolor=BORDER,
        darkcolor=BORDER,
        padding=(8, 6),
    )
    style.map(
        "TEntry",
        fieldbackground=[("readonly", "#f5f8fc")],
        foreground=[("readonly", INK)],
        bordercolor=[("focus", ACCENT)],
    )

    style.configure(
        "TButton",
        padding=(12, 7),
        background="#e8edf3",
        foreground=INK,
        bordercolor=BORDER,
        focuscolor=ACCENT,
    )
    style.map(
        "TButton",
        background=[
            ("active", "#dbe4ee"),
            ("pressed", "#cbd7e6"),
            ("disabled", "#eef1f5"),
        ],
        foreground=[("disabled", "#98a2b3")],
    )
    style.configure(
        "Primary.TButton",
        padding=(14, 7),
        background=ACCENT,
        foreground="#ffffff",
        bordercolor=ACCENT,
        focuscolor="#ffffff",
        font=(family, 10, "bold"),
    )
    style.map(
        "Primary.TButton",
        background=[
            ("active", "#175cd3"),
            ("pressed", "#1249a6"),
            ("disabled", "#a9c3e8"),
        ],
        foreground=[("disabled", "#f7faff")],
    )

    style.configure(
        "Treeview",
        background=CARD,
        fieldbackground=CARD,
        foreground=INK,
        rowheight=29,
        borderwidth=0,
        bordercolor=BORDER,
        font=(family, 10),
    )
    style.map(
        "Treeview",
        background=[("selected", SELECTION)],
        foreground=[("selected", INK)],
    )
    style.configure(
        "Treeview.Heading",
        background="#f2f5f9",
        foreground=INK,
        relief="flat",
        font=(family, 10, "bold"),
        padding=(6, 6),
    )
    style.map("Treeview.Heading", background=[("active", "#e8eef6")])

    root.option_add("*Font", (family, 10))
    return family
