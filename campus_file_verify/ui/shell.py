"""常驻侧栏、固定工具栏和独立滚动区域。"""

from __future__ import annotations

import math
import tkinter as tk
from collections.abc import Callable
from tkinter import ttk

from . import theme


def adaptive_pair(parent: ttk.Frame, first: ttk.Frame, second: ttk.Frame,
                  *, threshold: int, weights: tuple[int, int]) -> None:
    """按工作区可用宽度在并排卡片和纵向卡片间切换。"""
    mode = None
    gap = theme.dp(parent, 16)

    def resize(event=None):
        nonlocal mode
        width = event.width if event is not None else parent.winfo_width()
        wide = width >= theme.dp(parent, threshold)
        if wide == mode:
            return
        mode = wide
        parent.grid_columnconfigure(0, weight=weights[0] if wide else 1)
        parent.grid_columnconfigure(1, weight=weights[1] if wide else 0)
        first.grid(row=0, column=0, sticky="nsew", padx=(0, gap if wide else 0),
                   pady=(0, 0 if wide else gap))
        second.grid(row=0 if wide else 1, column=1 if wide else 0, sticky="nsew")

    parent.bind("<Configure>", resize, add="+")
    resize()


# 所有导航图标采用同一 18px 描边坐标系。
_ICONS = {
    "menu": ((3, 5, 15, 5), (3, 9, 15, 9), (3, 13, 15, 13)),
    "shield": ((9, 2, 15, 5, 15, 10, 13, 14, 9, 16, 5, 14, 3, 10, 3, 5, 9, 2),
               (6, 9, 8, 11, 12, 7)),
    "file": ((5, 2, 11, 2, 15, 6, 15, 16, 5, 16, 5, 2), (11, 2, 11, 6, 15, 6),
             (7, 10, 13, 10), (7, 13, 11, 13)),
    "folder": ((2, 5, 7, 5, 9, 7, 16, 7, 16, 15, 2, 15, 2, 5),),
    "lock": ((3, 8, 15, 8, 15, 16, 3, 16, 3, 8), (5, 8, 5, 5, 7, 2, 11, 2, 13, 5, 13, 8),
             (9, 11, 9, 13)),
    "send": ((2, 8, 16, 2, 12, 16, 9, 11, 2, 8), (9, 11, 16, 2)),
    "download": ((9, 2, 9, 12), (5, 8, 9, 12, 13, 8), (3, 12, 3, 16, 15, 16, 15, 12)),
    "key": ((3, 3, 7, 2, 11, 5, 11, 9, 7, 11, 3, 9, 3, 3), (10, 9, 16, 15),
            (13, 12, 15, 10), (15, 14, 17, 12)),
    "history": ((3, 5, 3, 2), (3, 5, 6, 5), (3, 5, 7, 2, 13, 3, 16, 7, 16, 11, 13, 15, 8, 16, 4, 13),
                (9, 5, 9, 9, 12, 11)),
    "settings": ((2, 4, 16, 4), (2, 9, 16, 9), (2, 14, 16, 14),
                 (6, 2, 6, 6), (12, 7, 12, 11), (7, 12, 7, 16)),
    "search": ((4, 3, 10, 3, 13, 6, 13, 10, 10, 13, 4, 13, 2, 10, 2, 6, 4, 3),
               (12, 12, 16, 16)),
}


def line_icon(parent: tk.Misc, name: str, color: str) -> tk.PhotoImage:
    """绘制本地透明线条图标，避免引入字体图标库或联网资源。"""
    size = theme.dp(parent, 18)
    ratio = size / 18
    result = tk.PhotoImage(master=parent, width=size, height=size)
    radius = max(0, round(ratio * 0.65))
    for path in _ICONS[name]:
        points = list(zip(path[::2], path[1::2]))
        for (ax, ay), (bx, by) in zip(points, points[1:]):
            steps = max(1, math.ceil(math.hypot(bx - ax, by - ay) * ratio * 2))
            for step in range(steps + 1):
                x = round((ax + (bx - ax) * step / steps) * ratio)
                y = round((ay + (by - ay) * step / steps) * ratio)
                result.put(color, to=(max(0, x - radius), max(0, y - radius),
                                     min(size, x + radius + 1), min(size, y + radius + 1)))
    return result


class ScrollableContent(ttk.Frame):
    """内容有独立的纵向视口，并在宽屏时将正文限制为 1200 设计像素。"""

    def __init__(self, parent: tk.Misc, *, padding: bool = True) -> None:
        super().__init__(parent)
        self.top = self.winfo_toplevel()
        self.grid_rowconfigure(0, weight=1)
        self.grid_columnconfigure(0, weight=1)
        self.canvas = tk.Canvas(self, width=1, height=1, bg=theme.BG,
                                highlightthickness=0, borderwidth=0)
        self.canvas.grid(row=0, column=0, sticky="nsew")
        self.scrollbar = ttk.Scrollbar(self, orient="vertical", command=self.canvas.yview)
        self.scrollbar.grid(row=0, column=1, sticky="ns")
        self.canvas.configure(yscrollcommand=self.scrollbar.set)
        space = theme.dp(self, theme.PAGE_PADDING) if padding else 0
        self.body = ttk.Frame(self.canvas, padding=space)
        self.window_id = self.canvas.create_window(0, 0, anchor="nw", window=self.body)
        self.body.bind("<Configure>", self._resize_region)
        self.canvas.bind("<Configure>", self._resize_body)
        self._wheel_bindings = {
            event: self.top.bind(event, self._on_wheel, add="+")
            for event in ("<MouseWheel>", "<Button-4>", "<Button-5>")
        }

    def _resize_region(self, _event=None) -> None:
        self.canvas.configure(scrollregion=(
            0, 0, self.canvas.winfo_width(),
            max(self.body.winfo_height(), self.canvas.winfo_height()),
        ))

    def _resize_body(self, event: tk.Event) -> None:
        width = min(event.width, theme.dp(self, theme.CONTENT_WIDTH))
        self.canvas.itemconfigure(self.window_id, width=max(1, width))
        self.canvas.coords(self.window_id, max(0, (event.width - width) // 2), 0)
        self._resize_region()

    def _on_wheel(self, event: tk.Event) -> str | None:
        if not self.winfo_ismapped() or (event.widget is not self.canvas and
                                        not str(event.widget).startswith(str(self.canvas) + ".")):
            return None
        # 保留表格、详情文本及下拉控件本身的鼠标交互。
        if isinstance(event.widget, (ttk.Treeview, tk.Text, ttk.Combobox, tk.Listbox)):
            return None
        if event.num in (4, 5):
            units = -1 if event.num == 4 else 1
        else:
            units = -round(event.delta / 120) or (-1 if event.delta > 0 else 1)
        if self.canvas.yview() != (0.0, 1.0):
            self.canvas.yview_scroll(units, "units")
            return "break"
        return None

    def destroy(self) -> None:
        for event, binding in self._wheel_bindings.items():
            if binding:
                try:
                    self.top.unbind(event, binding)
                except tk.TclError:
                    pass
        super().destroy()


class AppShell(ttk.Frame):
    """在窗口内固定导航和顶栏，业务页面使用原有 Tk 控件与回调。"""

    def __init__(self, top: tk.Misc, breadcrumb: str, *, search_var: tk.StringVar | None = None) -> None:
        super().__init__(top)
        self.top = top
        self.breadcrumb_var = tk.StringVar(master=top, value=breadcrumb)
        self._items: dict[str, ttk.Button] = {}
        self._icons: list[tk.PhotoImage] = []
        self._mode = ""
        self._manual_compact = False
        self._drawer_open = False
        self._search_box = None
        self._last_layout = None
        self.grid(row=0, column=0, sticky="nsew")
        top.grid_rowconfigure(0, weight=1)
        top.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(0, weight=1)
        self.grid_columnconfigure(1, weight=1)

        self.rail = tk.Frame(self, bg=theme.HEADER, width=theme.dp(self, theme.RAIL_WIDTH))
        self.rail.grid(row=0, column=0, sticky="ns")
        self.rail.grid_propagate(False)
        self.rail.grid_columnconfigure(0, weight=1)

        brand = tk.Frame(self.rail, bg=theme.HEADER, height=theme.dp(self, theme.TOOLBAR_HEIGHT))
        brand.grid(row=0, column=0, sticky="ew", padx=theme.dp(self, 8), pady=(theme.dp(self, 4), 0))
        brand.pack_propagate(False)
        self.brand_button = ttk.Button(
            brand, text="  文件安全管理", image=self._icon("shield", theme.CARD),
            compound="left", command=self.toggle_sidebar, style="Navigation.TButton",
        )
        self.brand_button.pack(fill="both", expand=True, padx=theme.dp(self, 4), pady=theme.dp(self, 4))
        self.nav = tk.Frame(self.rail, bg=theme.HEADER)
        self.nav.grid(row=1, column=0, sticky="nsew", padx=theme.dp(self, 8), pady=(theme.dp(self, 12), 0))
        self.rail.grid_rowconfigure(1, weight=1)

        workspace = ttk.Frame(self)
        workspace.grid(row=0, column=1, sticky="nsew")
        workspace.grid_columnconfigure(0, weight=1)
        workspace.grid_rowconfigure(1, weight=1)
        self.toolbar = ttk.Frame(workspace, style="Toolbar.TFrame", height=theme.dp(self, theme.TOOLBAR_HEIGHT))
        self.toolbar.grid(row=0, column=0, sticky="ew")
        self.toolbar.grid_propagate(False)
        self.toolbar.grid_rowconfigure(0, weight=1)
        self.toolbar.grid_columnconfigure(1, weight=1)
        menu_slot = ttk.Frame(self.toolbar, style="Toolbar.TFrame",
                              width=theme.dp(self, 32), height=theme.dp(self, 32))
        menu_slot.grid(row=0, column=0, padx=(theme.dp(self, 16), theme.dp(self, 8)), sticky="w")
        menu_slot.pack_propagate(False)
        self.menu_button = ttk.Button(menu_slot, text="切换导航", compound="image",
                                      image=self._icon("menu", theme.INK), command=self.toggle_sidebar,
                                      style="Icon.TButton")
        self.menu_button.pack(fill="both", expand=True)
        self.breadcrumb_label = ttk.Label(self.toolbar, textvariable=self.breadcrumb_var,
                                          width=1, style="Toolbar.TLabel")
        self.breadcrumb_label.grid(row=0, column=1, sticky="ew", padx=(0, theme.dp(self, 8)))

        if search_var is not None:
            self._search_box = ttk.Frame(self.toolbar, style="Toolbar.TFrame",
                                         width=theme.dp(self, 320), height=theme.dp(self, 36))
            self._search_box.grid(row=0, column=2, sticky="e", padx=(0, theme.dp(self, 24)))
            self._search_box.pack_propagate(False)
            self.search_entry = ttk.Entry(self._search_box, textvariable=search_var,
                                          style="Search.TEntry", width=1)
            self.search_entry.pack(fill="both", expand=True)
            self.search_entry.bind("<Escape>", lambda _event: search_var.set(""))
            search_icon = ttk.Label(self._search_box, image=self._icon("search", theme.MUTED),
                                    background=theme.BG)
            search_icon.place(x=theme.dp(self, 12), rely=0.5, anchor="w")
            search_icon.bind("<Button-1>", lambda _event: self.search_entry.focus_set())
            hint = ttk.Label(self._search_box, text="搜索登记记录", background=theme.BG,
                             foreground=theme.MUTED, font=theme.font(self, 13))
            hint.bind("<Button-1>", lambda _event: self.search_entry.focus_set())

            def update_hint(_event=None):
                if not search_var.get() and self.focus_get() is not self.search_entry:
                    hint.place(x=theme.dp(self, 32), rely=0.5, anchor="w")
                else:
                    hint.place_forget()

            self.search_entry.bind("<FocusIn>", update_hint)
            self.search_entry.bind("<FocusOut>", update_hint)
            search_var.trace_add("write", lambda *_args: update_hint())
            update_hint()
            style = ttk.Style(self)
            style.configure("Search.TEntry", padding=(theme.dp(self, 24), theme.dp(self, 3)))
        ttk.Separator(self.toolbar, orient="horizontal").place(relx=0, rely=1, relwidth=1, anchor="sw")

        self.content = ttk.Frame(workspace)
        self.content.grid(row=1, column=0, sticky="nsew")
        self.content.grid_rowconfigure(0, weight=1)
        self.content.grid_columnconfigure(0, weight=1)
        self.footer = ttk.Frame(workspace, padding=(theme.dp(self, 24), theme.dp(self, 4),
                                                   theme.dp(self, 24), theme.dp(self, 8)))
        self.footer.grid(row=2, column=0, sticky="ew")
        self.footer.grid_columnconfigure(0, weight=1)

        self.scrim = tk.Frame(self, bg="#d5dbe3", cursor="hand2")
        self.scrim.bind("<Button-1>", lambda _event: self.close_drawer())
        self._escape = self.top.bind("<Escape>", self._on_escape, add="+")
        self.bind("<Configure>", self._on_resize)

    def _icon(self, name: str, color: str) -> tk.PhotoImage:
        picture = line_icon(self, name, color)
        self._icons.append(picture)
        return picture

    def add_item(self, key: str, label: str, icon: str, callback: Callable[[], None]) -> ttk.Button:
        slot = tk.Frame(self.nav, bg=theme.HEADER, height=theme.dp(self, theme.NAV_HEIGHT))
        slot.pack(fill="x", pady=(0, theme.dp(self, 4)))
        slot.pack_propagate(False)

        def open_item() -> None:
            self.close_drawer()
            callback()

        button = ttk.Button(
            slot, text="  " + label,
            image=self._icon(icon, theme.HEADER_MUTED),
            compound="left", style="Navigation.TButton", command=open_item,
        )
        button.pack(fill="both", expand=True)
        self._items[key] = button
        return button

    def add_divider(self) -> None:
        tk.Frame(self.nav, bg=theme.RAIL_DIVIDER, height=theme.dp(self, 1)).pack(
            fill="x", pady=theme.dp(self, 12)
        )

    def set_active(self, key: str, breadcrumb: str | None = None) -> None:
        for name, item in self._items.items():
            item.state(["selected" if name == key else "!selected"])
        if breadcrumb is not None:
            self.breadcrumb_var.set(breadcrumb)

    def _on_resize(self, event: tk.Event) -> None:
        if event.widget is self:
            self._layout(event.width)

    def _layout(self, physical_width: int | None = None) -> None:
        width = physical_width if physical_width is not None else self.winfo_width()
        logical_width = width * 96 / self.winfo_fpixels("1i")
        if logical_width < theme.DRAWER_BREAKPOINT:
            mode = "drawer"
        elif logical_width < theme.COMPACT_BREAKPOINT or self._manual_compact:
            mode = "compact"
        else:
            mode = "expanded"
        if mode != self._mode:
            self._drawer_open = False
            self._mode = mode
        signature = (width, mode, self._drawer_open)
        if signature == self._last_layout:
            return
        self._last_layout = signature
        if self._drawer_open:
            rail_width = theme.dp(self, theme.RAIL_WIDTH)
            self.rail.grid_remove()
            self.grid_columnconfigure(0, minsize=theme.dp(self, theme.RAIL_COLLAPSED_WIDTH) if mode == "compact" else 0)
            self.scrim.place(x=rail_width, y=0, relwidth=1, relheight=1)
            self.rail.place(x=0, y=0, relheight=1, width=rail_width)
            self.scrim.lift()
            self.rail.lift()
            compact = False
        else:
            self.scrim.place_forget()
            self.rail.place_forget()
            rail_width = theme.dp(self, theme.RAIL_COLLAPSED_WIDTH if mode == "compact" else theme.RAIL_WIDTH)
            if mode == "drawer":
                self.rail.grid_remove()
                self.grid_columnconfigure(0, minsize=0)
            else:
                self.rail.configure(width=rail_width)
                self.grid_columnconfigure(0, minsize=rail_width)
                self.rail.grid()
            compact = mode == "compact"
        for item in (self.brand_button, *self._items.values()):
            item.configure(compound="image" if compact else "left",
                           style="Collapsed.Navigation.TButton" if compact else "Navigation.TButton")
        if self._search_box is not None:
            used = rail_width if mode != "drawer" else 0
            available = width - used
            self._search_box.configure(width=max(theme.dp(self, 120), min(
                theme.dp(self, 360), round(available * 0.36)
            )))

    def toggle_sidebar(self) -> None:
        if self._mode == "drawer" or (self._mode == "compact" and not self._manual_compact):
            self._drawer_open = not self._drawer_open
        else:
            self._manual_compact = not self._manual_compact
        self._layout()

    def close_drawer(self) -> None:
        if self._drawer_open:
            self._drawer_open = False
            self._layout()

    def _on_escape(self, _event=None) -> str | None:
        if self._drawer_open:
            self.close_drawer()
            self.menu_button.focus_set()
            return "break"
        return None

    def destroy(self) -> None:
        if self._escape:
            try:
                self.top.unbind("<Escape>", self._escape)
            except tk.TclError:
                pass
        super().destroy()
