"""Tkinter 主窗口。"""

from __future__ import annotations

import traceback
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from .. import APP_NAME
from ..bootstrap import Application, build_application
from ..config import AppPaths
from ..errors import AppError
from ..models import Registration, VerificationOutcome
from . import theme
from .dialogs import HistoryDialog, RegistrationDetailDialog

FILE_PLACEHOLDER = ""


class MainWindow:
    """首版主界面，覆盖 SRS 的 FR-01 至 FR-07。"""

    def __init__(self, root: tk.Tk, application: Application) -> None:
        self.root = root
        self.app = application
        self.family = theme.setup_styles(root)
        self._pending_path: Path | None = None
        self._registrations: dict[str, Registration] = {}
        self._abe_window = None

        self.path_var = tk.StringVar(value=FILE_PLACEHOLDER)
        self.selection_var = tk.StringVar(value="未选择登记记录")
        self.content_var = tk.StringVar(value="尚未核对")
        self.signature_var = tk.StringVar(value="尚未核对")
        self.message_var = tk.StringVar(value="选择登记记录后，点击“核对文件”。")
        self.meta_var = tk.StringVar(value="")
        self.status_var = tk.StringVar(value="")

        root.title(APP_NAME)
        root.geometry("1180x760")
        root.minsize(1000, 660)
        root.configure(bg=theme.BG)
        root.grid_rowconfigure(1, weight=1)
        root.grid_columnconfigure(0, weight=1)

        self._build_ui()
        self._load_registrations()
        self._update_key_text()
        self._update_status("就绪")

    # ------------------------------------------------------------- 界面构建

    def _build_ui(self) -> None:
        self._build_header()

        body = ttk.Frame(self.root, padding=(18, 14, 18, 10))
        body.grid(row=1, column=0, sticky="nsew")
        body.grid_columnconfigure(0, weight=1)
        body.grid_rowconfigure(1, weight=1)

        self._build_registration_area(body)
        self._build_content_area(body)

        ttk.Label(body, textvariable=self.status_var, style="StatusBar.TLabel").grid(
            row=2, column=0, sticky="ew", pady=(8, 0)
        )

    def _build_header(self) -> None:
        header = tk.Frame(self.root, bg=theme.NAVY, padx=24, pady=16)
        header.grid(row=0, column=0, sticky="ew")
        header.grid_columnconfigure(0, weight=1)

        left = tk.Frame(header, bg=theme.NAVY)
        left.grid(row=0, column=0, sticky="w")
        tk.Label(
            left,
            text=APP_NAME,
            bg=theme.NAVY,
            fg="#ffffff",
            font=(self.family, 20, "bold"),
        ).pack(anchor="w")
        tk.Label(
            left,
            text="定稿登记 · 完整性校验 · 数字签名验证 · 核对记录",
            bg=theme.NAVY,
            fg="#c9daee",
            font=(self.family, 10),
        ).pack(anchor="w", pady=(4, 0))

        right = tk.Frame(header, bg=theme.NAVY)
        right.grid(row=0, column=1, sticky="e")
        self.key_label = tk.Label(
            right,
            text="",
            bg=theme.NAVY,
            fg="#dce8f6",
            font=(self.family, 9),
            justify="right",
        )
        self.key_label.pack(anchor="e")
        tk.Label(
            right,
            text="本地离线运行 · SQLite 存储",
            bg=theme.NAVY,
            fg="#9fbede",
            font=(self.family, 9),
        ).pack(anchor="e", pady=(3, 0))
        self.abe_button = tk.Button(
            right,
            text="ABE 安全分发",
            command=self._open_abe,
            bg=theme.ACCENT,
            fg="#ffffff",
            activebackground="#175cd3",
            activeforeground="#ffffff",
            relief="flat",
            bd=0,
            padx=12,
            pady=5,
            cursor="hand2",
            font=(self.family, 9, "bold"),
        )
        self.abe_button.pack(anchor="e", pady=(8, 0))

    def _build_registration_area(self, body: ttk.Frame) -> None:
        card = ttk.LabelFrame(body, text=" 登记定稿并签名 ", padding=(14, 10))
        card.grid(row=0, column=0, sticky="ew", pady=(0, 12))
        card.grid_columnconfigure(1, weight=1)

        ttk.Label(card, text="文件", style="Card.TLabel").grid(
            row=0, column=0, sticky="w", padx=(0, 10)
        )
        self.path_entry = ttk.Entry(card, textvariable=self.path_var, state="readonly")
        self.path_entry.grid(row=0, column=1, sticky="ew")
        self.select_button = ttk.Button(
            card, text="选择文件…", command=self._choose_file
        )
        self.select_button.grid(row=0, column=2, padx=(10, 8))
        self.register_button = ttk.Button(
            card,
            text="登记并签名",
            style="Primary.TButton",
            command=self._register_selected_file,
            state="disabled",
        )
        self.register_button.grid(row=0, column=3)

        ttk.Label(
            card,
            text="系统按原始字节计算 SHA-256 并用本地私钥签名；登记不会修改原文件。",
            style="Muted.Card.TLabel",
        ).grid(row=1, column=0, columnspan=4, sticky="w", pady=(8, 0))

    def _build_content_area(self, body: ttk.Frame) -> None:
        content = ttk.Frame(body)
        content.grid(row=1, column=0, sticky="nsew")
        content.grid_rowconfigure(0, weight=0)
        content.grid_rowconfigure(1, weight=1)
        content.grid_columnconfigure(0, weight=3)
        content.grid_columnconfigure(1, weight=2)

        self._build_list_card(content)
        self._build_action_card(content)
        self._build_result_card(content)

    def _build_list_card(self, parent: ttk.Frame) -> None:
        card = ttk.LabelFrame(parent, text=" 登记列表 ")
        card.grid(row=0, column=0, rowspan=2, sticky="nsew", padx=(0, 12))
        card.grid_rowconfigure(0, weight=1)
        card.grid_columnconfigure(0, weight=1)

        tree_frame = ttk.Frame(card, style="Card.TFrame")
        tree_frame.grid(row=0, column=0, sticky="nsew")
        tree_frame.grid_rowconfigure(0, weight=1)
        tree_frame.grid_columnconfigure(0, weight=1)

        columns = ("id", "name", "path", "registered_at")
        self.tree = ttk.Treeview(
            tree_frame,
            columns=columns,
            show="headings",
            selectmode="browse",
            height=14,
        )
        headings = {
            "id": "登记编号",
            "name": "文件名",
            "path": "完整路径",
            "registered_at": "登记时间",
        }
        widths = {"id": 78, "name": 140, "path": 360, "registered_at": 145}
        for column in columns:
            self.tree.heading(column, text=headings[column])
            self.tree.column(
                column,
                width=widths[column],
                minwidth=56,
                anchor="w",
                stretch=column == "path",
            )
        self.tree.grid(row=0, column=0, sticky="nsew")
        vscroll = ttk.Scrollbar(tree_frame, orient="vertical", command=self.tree.yview)
        vscroll.grid(row=0, column=1, sticky="ns")
        hscroll = ttk.Scrollbar(tree_frame, orient="horizontal", command=self.tree.xview)
        hscroll.grid(row=1, column=0, sticky="ew")
        self.tree.configure(yscrollcommand=vscroll.set, xscrollcommand=hscroll.set)
        self.tree.bind("<<TreeviewSelect>>", self._on_tree_select)

        self.empty_label = ttk.Label(
            card,
            text="暂无登记记录，请先选择文件并登记定稿。",
            style="Muted.Card.TLabel",
        )
        self.empty_label.grid(row=1, column=0, sticky="w", pady=(8, 0))

    def _build_action_card(self, parent: ttk.Frame) -> None:
        card = ttk.LabelFrame(parent, text=" 核对操作 ")
        card.grid(row=0, column=1, sticky="ew")
        card.grid_columnconfigure(0, weight=1)
        card.grid_columnconfigure(1, weight=1)

        self.selection_label = ttk.Label(
            card,
            textvariable=self.selection_var,
            style="Card.TLabel",
            wraplength=360,
            justify="left",
        )
        self.selection_label.grid(row=0, column=0, columnspan=2, sticky="w")

        self.verify_button = ttk.Button(
            card,
            text="核对文件",
            style="Primary.TButton",
            command=self._verify_selected_file,
        )
        self.verify_button.grid(
            row=1, column=0, columnspan=2, sticky="ew", pady=(10, 0)
        )
        self.history_button = ttk.Button(
            card, text="查看历史", command=self._open_history
        )
        self.history_button.grid(
            row=2, column=0, sticky="ew", padx=(0, 4), pady=(8, 0)
        )
        self.detail_button = ttk.Button(card, text="登记详情", command=self._open_details)
        self.detail_button.grid(
            row=2, column=1, sticky="ew", padx=(4, 0), pady=(8, 0)
        )

        self.action_hint = ttk.Label(
            card,
            text="核对会按登记路径重新读取当前文件；每次核对都会追加一条记录。",
            style="Muted.Card.TLabel",
            wraplength=360,
            justify="left",
        )
        self.action_hint.grid(row=3, column=0, columnspan=2, sticky="w", pady=(10, 0))
        card.bind(
            "<Configure>",
            lambda event: self._update_wraplength(event, self.selection_label, self.action_hint),
        )

    def _build_result_card(self, parent: ttk.Frame) -> None:
        card = ttk.LabelFrame(parent, text=" 核对结果 ")
        card.grid(row=1, column=1, sticky="nsew", pady=(12, 0))
        card.grid_columnconfigure(0, weight=1)
        card.grid_columnconfigure(1, weight=1)
        card.grid_rowconfigure(1, weight=1)

        self.content_tile = self._make_result_tile(
            card,
            title="内容校验",
            caption="当前文件与登记摘要比较",
            value_var=self.content_var,
        )
        self.content_tile["frame"].grid(row=0, column=0, sticky="nsew", padx=(0, 6))
        self.signature_tile = self._make_result_tile(
            card,
            title="数字签名验证",
            caption="可信公钥验证当前文件",
            value_var=self.signature_var,
        )
        self.signature_tile["frame"].grid(row=0, column=1, sticky="nsew", padx=(6, 0))

        self.message_label = tk.Label(
            card,
            textvariable=self.message_var,
            bg=theme.CARD,
            fg=theme.INK,
            font=(self.family, 10),
            justify="left",
            anchor="nw",
            wraplength=400,
        )
        self.message_label.grid(
            row=1, column=0, columnspan=2, sticky="new", padx=2, pady=(10, 0)
        )
        ttk.Label(
            card,
            textvariable=self.meta_var,
            style="Muted.Card.TLabel",
        ).grid(row=2, column=0, columnspan=2, sticky="w", padx=2, pady=(6, 0))

        card.bind(
            "<Configure>",
            lambda event: self.message_label.configure(
                wraplength=max(220, event.width - 40)
            ),
        )

    def _make_result_tile(
        self,
        parent: tk.Misc,
        *,
        title: str,
        caption: str,
        value_var: tk.StringVar,
    ) -> dict[str, tk.Widget]:
        frame = tk.Frame(
            parent,
            bg=theme.NEUTRAL_BG,
            highlightthickness=1,
            highlightbackground=theme.BORDER,
        )
        frame.grid_columnconfigure(0, weight=1)
        title_label = tk.Label(
            frame,
            text=title,
            bg=theme.NEUTRAL_BG,
            fg=theme.MUTED,
            font=(self.family, 9),
            anchor="w",
        )
        title_label.grid(row=0, column=0, sticky="w", padx=12, pady=(9, 2))
        value_label = tk.Label(
            frame,
            textvariable=value_var,
            bg=theme.NEUTRAL_BG,
            fg=theme.MUTED,
            font=(self.family, 16, "bold"),
            anchor="w",
        )
        value_label.grid(row=1, column=0, sticky="w", padx=12)
        caption_label = tk.Label(
            frame,
            text=caption,
            bg=theme.NEUTRAL_BG,
            fg=theme.MUTED,
            font=(self.family, 8),
            anchor="w",
        )
        caption_label.grid(row=2, column=0, sticky="w", padx=12, pady=(2, 9))
        return {
            "frame": frame,
            "title": title_label,
            "value": value_label,
            "caption": caption_label,
            "value_var": value_var,
        }

    # --------------------------------------------------------------- 列表操作

    def _load_registrations(self, select_id: int | None = None) -> None:
        try:
            records = self.app.database.list_registrations()
        except Exception as exc:
            self._show_unexpected("读取登记列表", exc)
            records = []

        self._registrations.clear()
        self.tree.delete(*self.tree.get_children())
        for record in records:
            iid = str(record.id)
            self._registrations[iid] = record
            self.tree.insert(
                "",
                "end",
                iid=iid,
                values=(
                    record.id,
                    record.file_name,
                    record.file_path,
                    record.registered_at,
                ),
            )

        if records:
            self.empty_label.grid_remove()
        else:
            self.empty_label.grid()

        if select_id is not None and str(select_id) in self._registrations:
            iid = str(select_id)
            self.tree.selection_set(iid)
            self.tree.focus(iid)
            self.tree.see(iid)
            self._on_tree_select()
        elif not self.tree.selection():
            self.selection_var.set("未选择登记记录")
            self._reset_results()

    def _selected_registration(self) -> Registration | None:
        selection = self.tree.selection()
        if not selection:
            return None
        return self._registrations.get(selection[0])

    def _on_tree_select(self, _event: object | None = None) -> None:
        record = self._selected_registration()
        if record is None:
            self.selection_var.set("未选择登记记录")
        else:
            self.selection_var.set(f"已选择登记编号 {record.id} · {record.file_name}")
        self._reset_results()

    # --------------------------------------------------------------- 登记流程

    def _choose_file(self) -> None:
        chosen = filedialog.askopenfilename(
            parent=self.root,
            title="选择需要登记的定稿文件",
            filetypes=[("所有文件", "*.*")],
        )
        if not chosen:
            # SRS：取消选择时返回主界面，不改变已有状态。
            return
        self._pending_path = Path(chosen)
        self.path_var.set(chosen)
        self.register_button.state(["!disabled"])
        self._update_status("已选择文件，点击“登记并签名”后生效。")

    def _register_selected_file(self) -> None:
        if self._pending_path is None:
            messagebox.showinfo(
                "尚未选择文件",
                "请先点击“选择文件…”选择需要登记的定稿文件。",
                parent=self.root,
            )
            return

        pending = self._pending_path
        self._set_busy(True)
        try:
            record = self.app.registration_service.register_file(pending)
        except AppError as exc:
            messagebox.showerror("登记失败", str(exc), parent=self.root)
            return
        except Exception as exc:
            self._show_unexpected("登记", exc)
            return
        finally:
            self._set_busy(False)

        self._pending_path = None
        self.path_var.set(FILE_PLACEHOLDER)
        self.register_button.state(["disabled"])
        self._load_registrations(select_id=record.id)
        self._update_status(
            f"登记成功：登记编号 {record.id}，文件“{record.file_name}”。"
        )
        messagebox.showinfo(
            "登记成功",
            "文件已登记并生成数字签名。\n\n"
            f"登记编号：{record.id}\n"
            f"文件：{record.file_name}\n"
            f"SHA-256：{record.digest}",
            parent=self.root,
        )

    # --------------------------------------------------------------- 核对流程

    def _verify_selected_file(self) -> None:
        record = self._selected_registration()
        if record is None:
            messagebox.showinfo(
                "尚未选择登记记录",
                "请先在上方登记列表中选择一条登记记录。",
                parent=self.root,
            )
            return

        self._set_busy(True)
        try:
            outcome = self.app.verification_service.verify(record.id)
        except AppError as exc:
            messagebox.showerror("核对失败", str(exc), parent=self.root)
            return
        except Exception as exc:
            self._show_unexpected("核对", exc)
            return
        finally:
            self._set_busy(False)

        self._display_outcome(outcome)
        status = (
            f"核对完成：登记编号 {record.id}，内容校验为“{outcome.content_result}”，"
            f"签名验证为“{outcome.signature_result}”。"
        )
        if not outcome.log_saved:
            status += " 本次记录未保存。"
        self._update_status(status)

        if not outcome.log_saved:
            messagebox.showwarning(
                "核对记录未保存",
                outcome.log_error or "本次记录未保存。",
                parent=self.root,
            )

    def _display_outcome(self, outcome: VerificationOutcome) -> None:
        self._style_result_tile(self.content_tile, outcome.content_result)
        self._style_result_tile(self.signature_tile, outcome.signature_result)

        message = outcome.message
        if not outcome.log_saved:
            message += f"\n{outcome.log_error or '本次记录未保存。'}"
        self.message_var.set(message)

        if not outcome.log_saved:
            color = theme.BAD_FG
        elif outcome.content_result == "未执行":
            color = theme.WARN_FG
        elif outcome.content_result == "已变化" or outcome.signature_result == "失败":
            color = theme.BAD_FG
        else:
            color = theme.INK
        self.message_label.configure(fg=color)

        self.meta_var.set(
            f"核对时间：{outcome.verified_at}    耗时：{outcome.duration_ms} 毫秒"
        )

    def _style_result_tile(
        self,
        tile: dict[str, tk.Widget],
        result: str,
    ) -> None:
        if result in ("一致", "通过"):
            background, foreground = theme.OK_BG, theme.OK_FG
        elif result in ("已变化", "失败"):
            background, foreground = theme.BAD_BG, theme.BAD_FG
        elif result == "未执行":
            background, foreground = theme.WARN_BG, theme.WARN_FG
        else:
            background, foreground = theme.NEUTRAL_BG, theme.MUTED

        tile["value_var"].set(result)
        frame = tile["frame"]
        frame.configure(bg=background)
        frame.configure(
            highlightbackground=theme.BORDER if result == "尚未核对" else foreground
        )
        tile["title"].configure(bg=background)
        tile["value"].configure(bg=background, fg=foreground)
        tile["caption"].configure(bg=background)

    def _reset_results(self) -> None:
        self._style_result_tile(self.content_tile, "尚未核对")
        self._style_result_tile(self.signature_tile, "尚未核对")
        if self._selected_registration() is None:
            self.message_var.set("请先选择登记记录，再点击“核对文件”。")
        else:
            self.message_var.set("已选择登记记录，点击“核对文件”开始核对。")
        self.message_label.configure(fg=theme.INK)
        self.meta_var.set("")

    # --------------------------------------------------------------- 详情与历史

    def _open_history(self) -> None:
        record = self._selected_registration()
        if record is None:
            messagebox.showinfo(
                "尚未选择登记记录",
                "请先在上方登记列表中选择一条登记记录。",
                parent=self.root,
            )
            return
        try:
            HistoryDialog(self.root, self.app.database, record)
        except Exception as exc:
            self._show_unexpected("打开核对历史", exc)

    def _open_details(self) -> None:
        record = self._selected_registration()
        if record is None:
            messagebox.showinfo(
                "尚未选择登记记录",
                "请先在上方登记列表中选择一条登记记录。",
                parent=self.root,
            )
            return
        try:
            RegistrationDetailDialog(self.root, self.app.database, record)
        except Exception as exc:
            self._show_unexpected("打开登记详情", exc)

    def _open_abe(self) -> None:
        from .abe_window import AbeWindow

        if self._abe_window is not None:
            try:
                if self._abe_window.top.winfo_exists():
                    self._abe_window.top.deiconify()
                    self._abe_window.top.lift()
                    self._abe_window.top.focus_force()
                    return
            except tk.TclError:
                pass
        self._abe_window = AbeWindow(self.root, self.app.abe)
        self._abe_window.top.bind("<Destroy>", self._on_abe_destroyed, add="+")

    def _on_abe_destroyed(self, event: tk.Event) -> None:
        window = self._abe_window
        if window is not None and event.widget is window.top:
            self._abe_window = None

    # --------------------------------------------------------------- 辅助方法

    def _update_key_text(self) -> None:
        key_id = self.app.active_key.key_id
        self.key_label.configure(text=f"当前签名公钥：{key_id[:16]}…")

    def _update_status(self, message: str) -> None:
        self.status_var.set(f"{message}    数据目录：{self.app.paths.data_dir}")

    def _set_busy(self, busy: bool) -> None:
        self.root.configure(cursor="watch" if busy else "")
        if busy:
            for button in (
                self.select_button,
                self.register_button,
                self.verify_button,
                self.history_button,
                self.detail_button,
            ):
                button.state(["disabled"])
        else:
            self.select_button.state(["!disabled"])
            if self._pending_path is None:
                self.register_button.state(["disabled"])
            else:
                self.register_button.state(["!disabled"])
            for button in (self.verify_button, self.history_button, self.detail_button):
                button.state(["!disabled"])
        self.root.update_idletasks()

    def _show_unexpected(self, action: str, exc: Exception) -> None:
        traceback.print_exc()
        messagebox.showerror(
            f"{action}失败",
            f"{action}未完成：发生意外错误。\n\n{type(exc).__name__}: {exc}",
            parent=self.root,
        )

    @staticmethod
    def _update_wraplength(event: tk.Event, *labels: ttk.Label) -> None:
        for label in labels:
            label.configure(wraplength=max(220, event.width - 36))


def run(paths: AppPaths | None = None) -> int:
    """启动桌面程序；启动或初始化失败时给出可读提示。"""
    root = tk.Tk()
    root.withdraw()
    try:
        application = build_application(paths)
    except Exception as exc:
        traceback.print_exc()
        messagebox.showerror(
            "启动失败",
            f"无法初始化本地数据或签名密钥：\n{exc}",
            parent=root,
        )
        root.destroy()
        return 1

    root.deiconify()
    try:
        MainWindow(root, application)
    except Exception as exc:
        traceback.print_exc()
        messagebox.showerror(
            "启动失败",
            f"界面初始化失败：\n{exc}",
            parent=root,
        )
        root.destroy()
        return 1

    root.mainloop()
    return 0
