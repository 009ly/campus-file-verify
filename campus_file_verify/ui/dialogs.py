"""登记详情窗口与核对历史窗口。"""

from __future__ import annotations

import tkinter as tk
from tkinter import messagebox, ttk

from ..database import Database
from ..models import Registration
from . import theme


def _center(window: tk.Toplevel, parent: tk.Misc, width: int, height: int) -> None:
    parent.update_idletasks()
    window.update_idletasks()
    x = parent.winfo_rootx() + max(0, (parent.winfo_width() - width) // 2)
    y = parent.winfo_rooty() + max(0, (parent.winfo_height() - height) // 3)
    window.geometry(f"{width}x{height}+{x}+{y}")


class RegistrationDetailDialog:
    """只读展示一条登记记录的完整核对依据。"""

    def __init__(self, parent: tk.Misc, database: Database, registration: Registration) -> None:
        self.top = tk.Toplevel(parent)
        self.top.title(f"登记详情 - #{registration.id} {registration.file_name}")
        self.top.configure(bg=theme.BG)
        self.top.transient(parent)
        _center(self.top, parent, 820, 640)
        self.top.minsize(640, 480)

        family = theme.pick_font_family(self.top)

        header = ttk.Frame(self.top, padding=(18, 14, 18, 8))
        header.grid(row=0, column=0, sticky="ew")
        header.grid_columnconfigure(0, weight=1)
        ttk.Label(
            header,
            text=f"登记编号 #{registration.id}",
            style="DialogTitle.TLabel",
        ).grid(row=0, column=0, sticky="w")
        ttk.Label(
            header,
            text=registration.file_name,
            style="DialogMeta.TLabel",
        ).grid(row=1, column=0, sticky="w", pady=(2, 0))

        body = ttk.Frame(self.top, padding=(18, 0, 18, 8))
        body.grid(row=1, column=0, sticky="nsew")
        body.grid_rowconfigure(0, weight=1)
        body.grid_columnconfigure(0, weight=1)
        self.top.grid_rowconfigure(1, weight=1)
        self.top.grid_columnconfigure(0, weight=1)

        text_frame = tk.Frame(
            body,
            bg=theme.CARD,
            highlightthickness=1,
            highlightbackground=theme.BORDER,
        )
        text_frame.grid(row=0, column=0, sticky="nsew")
        text_frame.grid_rowconfigure(0, weight=1)
        text_frame.grid_columnconfigure(0, weight=1)

        self.text = tk.Text(
            text_frame,
            wrap="word",
            bg=theme.CARD,
            fg=theme.INK,
            font=(family, 10),
            relief="flat",
            borderwidth=0,
            highlightthickness=0,
            padx=16,
            pady=14,
            spacing1=2,
            spacing3=5,
            cursor="arrow",
        )
        self.text.grid(row=0, column=0, sticky="nsew")
        scrollbar = ttk.Scrollbar(text_frame, orient="vertical", command=self.text.yview)
        scrollbar.grid(row=0, column=1, sticky="ns")
        self.text.configure(yscrollcommand=scrollbar.set)
        self.text.tag_configure("label", foreground=theme.MUTED, font=(family, 9, "bold"))
        self.text.tag_configure("value", foreground=theme.INK, font=(family, 10))
        self.text.tag_configure(
            "mono", foreground=theme.INK, font=("Consolas", 9), lmargin1=16, lmargin2=16
        )
        self.text.tag_configure("note", foreground=theme.MUTED, font=(family, 9))

        try:
            key_record = database.get_key(registration.key_id)
            public_key_text = (
                key_record.public_key_pem.strip()
                if key_record is not None
                else "未找到可信公钥记录。"
            )
        except Exception as exc:  # 仅防御展示异常，不影响已有登记记录
            public_key_text = f"无法读取可信公钥：{exc}"

        self._add_field("完整路径", registration.file_path)
        self._add_field("登记时间", registration.registered_at)
        self._add_field("摘要算法", "SHA-256")
        self._add_field("登记摘要（64 位十六进制）", registration.digest, mono=True)
        self._add_field("签名算法", registration.algorithm)
        self._add_field("签名（Base64）", registration.signature, mono=True)
        self._add_field("可信公钥标识（公钥 SHA-256 指纹）", registration.key_id, mono=True)
        self._add_field("可信公钥（PEM）", public_key_text, mono=True)
        self.text.insert(
            "end",
            "登记记录只保存摘要、签名与公钥信息，不保存文件正文或私钥。\n"
            "历史核对始终以本窗口显示的公钥和签名为依据。",
            "note",
        )
        self.text.configure(state="disabled")

        footer = ttk.Frame(self.top, padding=(18, 0, 18, 14))
        footer.grid(row=2, column=0, sticky="ew")
        footer.grid_columnconfigure(0, weight=1)
        ttk.Button(footer, text="关闭", command=self.top.destroy).grid(
            row=0, column=1, sticky="e"
        )
        self.top.bind("<Escape>", lambda _event: self.top.destroy())
        self.top.focus_set()

    def _add_field(self, label: str, value: str, *, mono: bool = False) -> None:
        self.text.insert("end", f"{label}\n", "label")
        self.text.insert("end", f"{value}\n\n", "mono" if mono else "value")


class HistoryDialog:
    """按核对时间从近到远展示某条登记记录的历次核对日志。"""

    def __init__(
        self,
        parent: tk.Misc,
        database: Database,
        registration: Registration,
    ) -> None:
        self.database = database
        self.registration = registration
        self.top = tk.Toplevel(parent)
        self.top.title(f"核对历史 - #{registration.id} {registration.file_name}")
        self.top.configure(bg=theme.BG)
        self.top.transient(parent)
        _center(self.top, parent, 960, 560)
        self.top.minsize(760, 420)

        family = theme.pick_font_family(self.top)

        header = ttk.Frame(self.top, padding=(18, 14, 18, 8))
        header.grid(row=0, column=0, sticky="ew")
        header.grid_columnconfigure(0, weight=1)
        ttk.Label(
            header,
            text=f"登记编号 #{registration.id}",
            style="DialogTitle.TLabel",
        ).grid(row=0, column=0, sticky="w")
        ttk.Label(
            header,
            text=f"文件：{registration.file_name}",
            style="DialogMeta.TLabel",
        ).grid(row=1, column=0, sticky="w", pady=(2, 0))
        self.path_label = ttk.Label(
            header,
            text=f"完整路径：{registration.file_path}",
            style="DialogMeta.TLabel",
        )
        self.path_label.grid(row=2, column=0, sticky="w", pady=(2, 0))
        header.bind(
            "<Configure>",
            lambda event: self.path_label.configure(wraplength=max(360, event.width - 36)),
        )

        body = ttk.Frame(self.top, padding=(18, 0, 18, 8))
        body.grid(row=1, column=0, sticky="nsew")
        body.grid_rowconfigure(0, weight=1)
        body.grid_columnconfigure(0, weight=1)
        self.top.grid_rowconfigure(1, weight=1)
        self.top.grid_columnconfigure(0, weight=1)

        tree_frame = ttk.Frame(body, style="Card.TFrame")
        tree_frame.grid(row=0, column=0, sticky="nsew")
        tree_frame.grid_rowconfigure(0, weight=1)
        tree_frame.grid_columnconfigure(0, weight=1)

        columns = ("file", "verified_at", "content", "signature", "reason", "duration")
        self.tree = ttk.Treeview(
            tree_frame,
            columns=columns,
            show="headings",
            selectmode="browse",
        )
        headings = {
            "file": "文件名",
            "verified_at": "核对时间",
            "content": "内容校验",
            "signature": "验签结果",
            "reason": "异常原因",
            "duration": "耗时(ms)",
        }
        widths = {
            "file": 160,
            "verified_at": 155,
            "content": 82,
            "signature": 82,
            "reason": 330,
            "duration": 82,
        }
        for column in columns:
            self.tree.heading(column, text=headings[column])
            self.tree.column(
                column,
                width=widths[column],
                minwidth=60,
                anchor="w",
                stretch=column == "reason",
            )
        self.tree.grid(row=0, column=0, sticky="nsew")
        vscroll = ttk.Scrollbar(tree_frame, orient="vertical", command=self.tree.yview)
        vscroll.grid(row=0, column=1, sticky="ns")
        hscroll = ttk.Scrollbar(tree_frame, orient="horizontal", command=self.tree.xview)
        hscroll.grid(row=1, column=0, sticky="ew")
        self.tree.configure(yscrollcommand=vscroll.set, xscrollcommand=hscroll.set)
        self.tree.tag_configure("ok", foreground=theme.OK_FG)
        self.tree.tag_configure("fail", foreground=theme.BAD_FG)
        self.tree.tag_configure("warn", foreground=theme.WARN_FG)

        self.empty_label = tk.Label(
            tree_frame,
            text="暂无核对记录",
            bg=theme.CARD,
            fg=theme.MUTED,
            font=(family, 11),
        )

        footer = ttk.Frame(self.top, padding=(18, 0, 18, 14))
        footer.grid(row=2, column=0, sticky="ew")
        footer.grid_columnconfigure(0, weight=1)
        ttk.Label(
            footer,
            text="核对日志由核对流程自动写入，界面仅供查询，不能修改已有结果。",
            style="Muted.TLabel",
        ).grid(row=0, column=0, sticky="w")
        ttk.Button(footer, text="刷新", command=self.refresh).grid(
            row=0, column=1, padx=(10, 8)
        )
        ttk.Button(footer, text="关闭", command=self.top.destroy).grid(row=0, column=2)
        self.top.bind("<Escape>", lambda _event: self.top.destroy())
        self.top.focus_set()

        self.refresh()

    def refresh(self) -> None:
        try:
            logs = self.database.list_verification_logs(self.registration.id)
        except Exception as exc:
            messagebox.showerror(
                "读取失败",
                f"无法读取核对历史：{exc}",
                parent=self.top,
            )
            return

        self.tree.delete(*self.tree.get_children())
        for log in logs:
            if log.content_result == "未执行":
                tag = "warn"
            elif log.content_result == "一致" and log.signature_result == "通过":
                tag = "ok"
            else:
                tag = "fail"
            self.tree.insert(
                "",
                "end",
                values=(
                    self.registration.file_name,
                    log.verified_at,
                    log.content_result,
                    log.signature_result,
                    log.error_reason or "—",
                    log.duration_ms,
                ),
                tags=(tag,),
            )

        if logs:
            self.empty_label.place_forget()
        else:
            self.empty_label.place(relx=0.5, rely=0.5, anchor="center")
