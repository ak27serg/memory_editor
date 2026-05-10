#!/usr/bin/env python3
"""
Memory Editor — scan and edit process memory on Windows.
Tested on Python 3.6+, no third-party dependencies.
"""

import tkinter as tk
from tkinter import ttk, messagebox, simpledialog
import ctypes
import ctypes.wintypes as wintypes
import struct
import threading
import time
from typing import Optional, List, Callable

# ── Windows API ────────────────────────────────────────────────────────────────

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

PROCESS_VM_READ          = 0x0010
PROCESS_VM_WRITE         = 0x0020
PROCESS_VM_OPERATION     = 0x0008
PROCESS_QUERY_INFORMATION = 0x0400
TH32CS_SNAPPROCESS       = 0x00000002
MEM_COMMIT               = 0x1000
PAGE_NOACCESS            = 0x01
PAGE_GUARD               = 0x100


class PROCESSENTRY32(ctypes.Structure):
    _fields_ = [
        ("dwSize",              wintypes.DWORD),
        ("cntUsage",            wintypes.DWORD),
        ("th32ProcessID",       wintypes.DWORD),
        ("th32DefaultHeapID",   ctypes.c_size_t),   # ULONG_PTR — 8 bytes on x64
        ("th32ModuleID",        wintypes.DWORD),
        ("cntThreads",          wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase",      wintypes.LONG),
        ("dwFlags",             wintypes.DWORD),
        ("szExeFile",           ctypes.c_char * 260),
    ]


class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BaseAddress",       ctypes.c_void_p),
        ("AllocationBase",    ctypes.c_void_p),
        ("AllocationProtect", wintypes.DWORD),
        ("RegionSize",        ctypes.c_size_t),
        ("State",             wintypes.DWORD),
        ("Protect",           wintypes.DWORD),
        ("Type",              wintypes.DWORD),
    ]


# ── Value type registry ────────────────────────────────────────────────────────

# name -> (struct_fmt, byte_size)  fmt=None means string
VALUE_TYPES = {
    "Int8":   ("b", 1),
    "UInt8":  ("B", 1),
    "Int16":  ("h", 2),
    "UInt16": ("H", 2),
    "Int32":  ("i", 4),
    "UInt32": ("I", 4),
    "Int64":  ("q", 8),
    "UInt64": ("Q", 8),
    "Float":  ("f", 4),
    "Double": ("d", 8),
    "String": (None, None),
}

FLOAT_TYPES = {"Float", "Double"}

SCAN_TYPES_FIRST = [
    "Exact Value", "Greater Than", "Less Than", "Between",
]
SCAN_TYPES_NEXT = [
    "Exact Value", "Greater Than", "Less Than", "Between",
    "Changed", "Unchanged", "Increased", "Decreased",
    "Increased By", "Decreased By",
]


# ── Core helpers ───────────────────────────────────────────────────────────────

def list_processes():
    """Return sorted list of (pid, exe_name) for all running processes."""
    snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snap == wintypes.HANDLE(-1).value:
        return []
    try:
        procs = []
        entry = PROCESSENTRY32()
        entry.dwSize = ctypes.sizeof(PROCESSENTRY32)
        if kernel32.Process32First(snap, ctypes.byref(entry)):
            while True:
                name = entry.szExeFile.decode("utf-8", errors="replace")
                procs.append((entry.th32ProcessID, name))
                if not kernel32.Process32Next(snap, ctypes.byref(entry)):
                    break
        return sorted(procs, key=lambda x: x[1].lower())
    finally:
        kernel32.CloseHandle(snap)


class ProcessHandle:
    def __init__(self, pid):
        access = (PROCESS_VM_READ | PROCESS_VM_WRITE |
                  PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION)
        self.handle = kernel32.OpenProcess(access, False, pid)
        if not self.handle:
            raise OSError(
                f"Cannot open PID {pid} (error {ctypes.get_last_error()}). "
                "Try running as Administrator."
            )
        self.pid = pid

    def close(self):
        if self.handle:
            kernel32.CloseHandle(self.handle)
            self.handle = None

    def read(self, address, size):
        buf = ctypes.create_string_buffer(size)
        n = ctypes.c_size_t()
        ok = kernel32.ReadProcessMemory(
            self.handle, ctypes.c_void_p(address), buf, size, ctypes.byref(n)
        )
        return bytes(buf) if ok and n.value == size else None

    def write(self, address, data):
        buf = ctypes.create_string_buffer(data)
        n = ctypes.c_size_t()
        ok = kernel32.WriteProcessMemory(
            self.handle, ctypes.c_void_p(address), buf, len(data), ctypes.byref(n)
        )
        return bool(ok and n.value == len(data))

    def readable_regions(self):
        """Yield (base, size) for all committed, accessible memory regions."""
        mbi = MEMORY_BASIC_INFORMATION()
        addr = 0
        while True:
            ret = kernel32.VirtualQueryEx(
                self.handle, ctypes.c_void_p(addr),
                ctypes.byref(mbi), ctypes.sizeof(mbi)
            )
            if not ret:
                break
            base = mbi.BaseAddress or 0
            size = mbi.RegionSize
            protect = mbi.Protect
            if (mbi.State == MEM_COMMIT
                    and protect != PAGE_NOACCESS
                    and not (protect & PAGE_GUARD)):
                yield base, size
            addr = base + size
            if addr >= 0x7FFFFFFF0000:   # top of 64-bit user space
                break


# ── Scan result / watchlist entry (plain classes for Python 3.6 compat) ───────

class ScanResult:
    __slots__ = ("address", "value", "prev_value")

    def __init__(self, address, value, prev_value):
        self.address    = address
        self.value      = value       # raw bytes
        self.prev_value = prev_value  # raw bytes


class WatchEntry:
    __slots__ = ("address", "description", "vtype", "frozen", "freeze_value")

    def __init__(self, address, description, vtype):
        self.address     = address
        self.description = description
        self.vtype       = vtype
        self.frozen      = False
        self.freeze_value = b""


# ── Scanner ────────────────────────────────────────────────────────────────────

class Scanner:
    def __init__(self, proc):
        self.proc = proc
        self.results = []        # type: List[ScanResult]
        self.is_first_scan = True

    # ── value encoding / decoding ──────────────────────────────────────────

    def pack(self, text, vtype):
        """Parse text into raw bytes for vtype, or raise ValueError."""
        if vtype == "String":
            return text.encode("utf-8")
        fmt, _ = VALUE_TYPES[vtype]
        try:
            num = float(text) if vtype in FLOAT_TYPES else int(text, 0)
            return struct.pack("<" + fmt, num)
        except (ValueError, struct.error) as e:
            raise ValueError(f"Cannot parse '{text}' as {vtype}: {e}")

    def unpack(self, data, vtype):
        """Decode raw bytes to a display string."""
        if vtype == "String":
            return data.decode("utf-8", errors="replace")
        fmt, size = VALUE_TYPES[vtype]
        if len(data) < size:
            return "???"
        try:
            val = struct.unpack("<" + fmt, data[:size])[0]
            if vtype in FLOAT_TYPES:
                return f"{val:.6g}"
            return str(val)
        except struct.error:
            return "???"

    # ── comparison ────────────────────────────────────────────────────────

    def _to_num(self, data, vtype):
        fmt, size = VALUE_TYPES[vtype]
        return struct.unpack("<" + fmt, data[:size])[0]

    def _matches(self, current, target, prev, scan_type, vtype):
        if scan_type == "Exact Value":
            return current == target
        if vtype == "String":
            return False   # string only supports exact

        cur = self._to_num(current, vtype)
        tgt = self._to_num(target, vtype) if target else 0
        prv = self._to_num(prev,   vtype) if prev   else 0

        if scan_type == "Greater Than":   return cur > tgt
        if scan_type == "Less Than":      return cur < tgt
        if scan_type == "Changed":        return cur != prv
        if scan_type == "Unchanged":      return cur == prv
        if scan_type == "Increased":      return cur > prv
        if scan_type == "Decreased":      return cur < prv
        if scan_type == "Increased By":   return cur == prv + tgt
        if scan_type == "Decreased By":   return cur == prv - tgt
        return False

    def _between(self, current, lo_bytes, hi_bytes, vtype):
        lo = self._to_num(lo_bytes, vtype)
        hi = self._to_num(hi_bytes, vtype)
        cur = self._to_num(current, vtype)
        return lo <= cur <= hi

    # ── scanning ──────────────────────────────────────────────────────────

    def first_scan(self, value_text, vtype, scan_type,
                   value2_text="", progress_cb=None, cancel_flag=None):
        target = lo = hi = None
        if scan_type == "Between":
            lo = self.pack(value_text,  vtype)
            hi = self.pack(value2_text, vtype)
            size = len(lo)
        elif scan_type not in ("Changed", "Unchanged", "Increased", "Decreased"):
            target = self.pack(value_text, vtype)
            size = len(target)
        else:
            raise ValueError("This scan type requires a previous scan first.")

        results = []
        regions = list(self.proc.readable_regions())
        total = len(regions)

        for i, (base, region_size) in enumerate(regions):
            if cancel_flag and cancel_flag():
                break
            if progress_cb:
                progress_cb(i, total)

            data = self.proc.read(base, region_size)
            if not data:
                continue

            # aligned scan for numeric types (faster, games use aligned storage)
            step = 1 if vtype == "String" else size
            end = len(data) - size + 1

            offset = 0
            while offset < end:
                chunk = data[offset:offset + size]
                if scan_type == "Between":
                    hit = self._between(chunk, lo, hi, vtype)
                else:
                    hit = self._matches(chunk, target, b"", scan_type, vtype)
                if hit:
                    results.append(ScanResult(base + offset, chunk, chunk))
                offset += step

        self.results = results
        self.is_first_scan = False
        if progress_cb:
            progress_cb(total, total)

    def next_scan(self, value_text, vtype, scan_type,
                  value2_text="", progress_cb=None, cancel_flag=None):
        needs_value = scan_type not in (
            "Changed", "Unchanged", "Increased", "Decreased"
        )
        target = lo = hi = None
        if scan_type == "Between":
            lo = self.pack(value_text,  vtype)
            hi = self.pack(value2_text, vtype)
            size = len(lo)
        elif needs_value:
            target = self.pack(value_text, vtype)
            size = len(target)
        else:
            _, size = VALUE_TYPES[vtype]

        new_results = []
        total = len(self.results)

        for i, r in enumerate(self.results):
            if cancel_flag and cancel_flag():
                break
            if progress_cb and i % 5000 == 0:
                progress_cb(i, total)

            current = self.proc.read(r.address, size)
            if current is None:
                continue

            if scan_type == "Between":
                hit = self._between(current, lo, hi, vtype)
            else:
                hit = self._matches(current, target, r.value, scan_type, vtype)

            if hit:
                new_results.append(ScanResult(r.address, current, r.value))

        self.results = new_results
        if progress_cb:
            progress_cb(total, total)

    def reset(self):
        self.results = []
        self.is_first_scan = True


# ── Process picker widget ──────────────────────────────────────────────────────

class ProcessPicker(ttk.Frame):
    """
    Entry + dropdown button that opens a Treeview popup.
    Processes with the same exe name are grouped under one expandable node.
    Single-instance processes appear as flat rows.
    """

    def __init__(self, master, on_attach=None, width=52, **kw):
        super().__init__(master, **kw)
        self._on_attach   = on_attach   # called with (pid, name) on Enter / attach
        self._proc_list   = []          # [(pid, name)]
        self.selected_pid  = None
        self.selected_name = None
        self._popup        = None
        self._tree         = None
        self._outside_bind = None

        self._var = tk.StringVar()
        self._entry = ttk.Entry(self, textvariable=self._var, width=width)
        self._entry.pack(side="left", fill="x", expand=True)

        self._btn = ttk.Button(self, text="▾", width=3,
                               command=self._toggle_popup)
        self._btn.pack(side="left")

        self._entry.bind("<KeyRelease>", self._on_key)
        self._entry.bind("<Return>",     lambda e: self._on_enter())
        self._entry.bind("<KP_Enter>",   lambda e: self._on_enter())
        self._entry.bind("<Escape>",     lambda e: self._close_popup())
        self._entry.bind("<Down>",       lambda e: self._open_popup())

    # ── public API ─────────────────────────────────────────────────────────

    def set_processes(self, proc_list):
        self._proc_list = proc_list
        if self._popup and self._popup.winfo_exists():
            self._populate_tree()

    def get_text(self):
        return self._var.get()

    def focus(self):
        self._entry.focus_set()

    # ── internal ───────────────────────────────────────────────────────────

    def _filtered(self):
        q = self._var.get().lower()
        return [(pid, name) for pid, name in self._proc_list
                if q in name.lower() or q in str(pid)]

    def _on_key(self, event):
        if event.keysym in ("Escape", "Tab", "Return", "KP_Enter",
                             "Up", "Down", "Left", "Right"):
            return
        self._open_popup()

    def _on_enter(self):
        if self._on_attach:
            self._on_attach()

    def _toggle_popup(self):
        if self._popup and self._popup.winfo_exists():
            self._close_popup()
        else:
            self._open_popup()

    def _open_popup(self):
        if self._popup and self._popup.winfo_exists():
            self._populate_tree()
            return

        # Position popup flush below the entry row
        self.update_idletasks()
        x  = self._entry.winfo_rootx()
        y  = self._entry.winfo_rooty() + self._entry.winfo_height() + 2
        w  = self._entry.winfo_width() + self._btn.winfo_width()

        self._popup = tk.Toplevel(self)
        self._popup.wm_overrideredirect(True)
        self._popup.geometry(f"{w}x260+{x}+{y}")
        self._popup.configure(bg=SURFACE)
        self._popup.lift()

        inner = ttk.Frame(self._popup)
        inner.pack(fill="both", expand=True, padx=1, pady=1)

        self._tree = ttk.Treeview(inner, show="tree", selectmode="browse")
        self._tree.tag_configure("group", foreground=ACCENT,
                                 font=("Segoe UI", 9, "bold"))
        self._tree.tag_configure("leaf",  foreground=FG)

        vsb = ttk.Scrollbar(inner, orient="vertical",
                             command=self._tree.yview)
        self._tree.configure(yscrollcommand=vsb.set)
        self._tree.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")

        self._tree.bind("<ButtonRelease-1>", self._on_tree_click)
        self._tree.bind("<Return>",           self._on_tree_enter)
        self._tree.bind("<<TreeviewOpen>>",   self._on_group_open)
        self._tree.bind("<<TreeviewClose>>",  self._on_group_close)

        self._populate_tree()

        # Close when clicking anywhere outside the popup
        self._outside_bind = self.winfo_toplevel().bind(
            "<Button-1>", self._on_outside_click, add="+")

    def _close_popup(self):
        if self._outside_bind:
            try:
                self.winfo_toplevel().unbind("<Button-1>", self._outside_bind)
            except Exception:
                pass
            self._outside_bind = None
        if self._popup:
            try:
                self._popup.destroy()
            except Exception:
                pass
            self._popup = None
            self._tree  = None

    def _populate_tree(self):
        if not self._tree:
            return
        self._tree.delete(*self._tree.get_children())

        # Group by exe name
        groups = {}
        for pid, name in self._filtered():
            groups.setdefault(name, []).append(pid)

        for name in sorted(groups, key=str.lower):
            pids = sorted(groups[name])
            if len(pids) == 1:
                self._tree.insert(
                    "", "end",
                    iid=f"pid:{pids[0]}",
                    text=f"  {name}  (PID {pids[0]})",
                    tags=("leaf",))
            else:
                group_id = f"grp:{name}"
                self._tree.insert(
                    "", "end",
                    iid=group_id,
                    text=f"  {name}  ({len(pids)} instances)",
                    tags=("group",), open=False)
                for pid in pids:
                    self._tree.insert(
                        group_id, "end",
                        iid=f"pid:{pid}",
                        text=f"      PID {pid}",
                        tags=("leaf",))

        # Auto-expand groups when the user is searching
        if self._var.get().strip():
            for iid in self._tree.get_children():
                if iid.startswith("grp:"):
                    self._tree.item(iid, open=True)

    # ── tree event handlers ────────────────────────────────────────────────

    def _on_tree_click(self, event):
        iid = self._tree.identify_row(event.y)
        if not iid:
            return
        if iid.startswith("grp:"):
            # toggle expand — let Treeview handle it via the open arrow;
            # clicking anywhere on the row also toggles
            self._tree.item(iid, open=not self._tree.item(iid, "open"))
        else:
            self._select(iid)

    def _on_tree_enter(self, event):
        sel = self._tree.selection()
        if sel:
            iid = sel[0]
            if iid.startswith("pid:"):
                self._select(iid)

    def _on_group_open(self, event):
        iid = self._tree.focus()
        if iid.startswith("grp:"):
            name = iid[4:]
            self._tree.item(iid, text=f"  {name}  "
                            f"({len(self._tree.get_children(iid))} instances)  ▾")

    def _on_group_close(self, event):
        iid = self._tree.focus()
        if iid.startswith("grp:"):
            name = iid[4:]
            self._tree.item(iid, text=f"  {name}  "
                            f"({len(self._tree.get_children(iid))} instances)")

    def _select(self, pid_iid):
        pid = int(pid_iid[4:])
        name = next((n for p, n in self._proc_list if p == pid), "")
        self.selected_pid  = pid
        self.selected_name = name
        self._var.set(f"{name}  (PID {pid})")
        self._close_popup()
        if self._on_attach:
            self._on_attach()

    def _on_outside_click(self, event):
        if not (self._popup and self._popup.winfo_exists()):
            return
        try:
            px, py = self._popup.winfo_rootx(), self._popup.winfo_rooty()
            pw, ph = self._popup.winfo_width(),  self._popup.winfo_height()
            inside = px <= event.x_root <= px + pw and py <= event.y_root <= py + ph
        except Exception:
            inside = False
        if not inside:
            self._close_popup()


# ── GUI ────────────────────────────────────────────────────────────────────────

BG        = "#1e1e2e"
SURFACE   = "#313244"
OVERLAY   = "#45475a"
FG        = "#cdd6f4"
ACCENT    = "#89b4fa"
GREEN     = "#a6e3a1"
RED       = "#f38ba8"
YELLOW    = "#fab387"
MUTED     = "#6c7086"


class MemoryEditorApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Memory Editor")
        self.geometry("1020x700")
        self.minsize(800, 540)
        self.configure(bg=BG)

        self.proc_handle  = None   # type: Optional[ProcessHandle]
        self.scanner      = None   # type: Optional[Scanner]
        self.watchlist    = []     # type: List[WatchEntry]
        self._cancel_scan = False
        self._scan_thread  = None   # type: Optional[threading.Thread]
        self._freeze_running = False

        self._apply_styles()
        self._build_ui()
        self._start_freeze_loop()
        self._refresh_procs()
        self.protocol("WM_DELETE_WINDOW", self._on_close)

    # ── Styles ────────────────────────────────────────────────────────────────

    def _apply_styles(self):
        s = ttk.Style(self)
        s.theme_use("clam")
        s.configure(".",
                    background=BG, foreground=FG,
                    fieldbackground=SURFACE, font=("Segoe UI", 9))
        s.configure("TFrame",     background=BG)
        s.configure("TLabel",     background=BG, foreground=FG)
        s.configure("TSeparator", background=OVERLAY)
        s.configure("TButton",    background=OVERLAY, foreground=FG, padding=4)
        s.map("TButton",
              background=[("active", ACCENT)],
              foreground=[("active", BG)])
        s.configure("Accent.TButton",
                    background=ACCENT, foreground=BG,
                    font=("Segoe UI", 9, "bold"))
        s.map("Accent.TButton", background=[("active", "#b4befe")])
        s.configure("TCombobox",
                    fieldbackground=SURFACE, foreground=FG,
                    selectbackground=ACCENT, selectforeground=BG)
        s.configure("TEntry",
                    fieldbackground=SURFACE, foreground=FG,
                    insertcolor=FG)
        s.configure("TLabelframe",
                    background=BG, bordercolor=OVERLAY)
        s.configure("TLabelframe.Label",
                    background=BG, foreground=ACCENT,
                    font=("Segoe UI", 9, "bold"))
        s.configure("Treeview",
                    background=SURFACE, foreground=FG,
                    fieldbackground=SURFACE, rowheight=22)
        s.configure("Treeview.Heading",
                    background=OVERLAY, foreground=ACCENT,
                    font=("Segoe UI", 9, "bold"))
        s.map("Treeview", background=[("selected", "#585b70")])
        s.configure("TCheckbutton", background=BG, foreground=FG)
        s.configure("TProgressbar", troughcolor=SURFACE, background=ACCENT)
        s.configure("TNotebook",    background=BG, bordercolor=OVERLAY)
        s.configure("TNotebook.Tab",
                    background=OVERLAY, foreground=FG, padding=[10, 4])
        s.map("TNotebook.Tab",
              background=[("selected", SURFACE)],
              foreground=[("selected", ACCENT)])

    # ── UI construction ───────────────────────────────────────────────────────

    def _build_ui(self):
        self._build_topbar()
        self._build_main()
        # Clam theme blanks readonly comboboxes on focus-out; restore on every focus-in.
        self.bind_all("<FocusIn>", lambda e: self._restore_combos(), add="+")

    def _build_topbar(self):
        bar = ttk.Frame(self)
        bar.pack(fill="x", padx=8, pady=(8, 4))

        ttk.Label(bar, text="Process:").pack(side="left")

        self.proc_picker = ProcessPicker(
            bar, on_attach=self._toggle_attach, width=52)
        self.proc_picker.pack(side="left", padx=(4, 4))

        ttk.Button(bar, text="Refresh",
                   command=self._refresh_procs).pack(side="left", padx=2)
        self.attach_btn = ttk.Button(
            bar, text="Attach", style="Accent.TButton",
            command=self._toggle_attach)
        self.attach_btn.pack(side="left", padx=2)

        self.status_lbl = ttk.Label(bar, text="Not attached", foreground=RED)
        self.status_lbl.pack(side="left", padx=12)

    def _build_main(self):
        main = ttk.Frame(self)
        main.pack(fill="both", expand=True, padx=8, pady=(0, 8))

        self._build_scan_panel(main)
        self._build_right_panel(main)

    def _build_scan_panel(self, parent):
        pane = ttk.LabelFrame(parent, text="Scanner", padding=8)
        pane.pack(side="left", fill="y", padx=(0, 6))
        pane.pack_propagate(False)
        pane.configure(width=210)

        # Value type
        ttk.Label(pane, text="Value Type").pack(anchor="w")
        self.vtype_var = tk.StringVar(value="Int32")
        self.vtype_cb = ttk.Combobox(
            pane, textvariable=self.vtype_var,
            values=list(VALUE_TYPES.keys()), state="readonly", width=16)
        self.vtype_cb.pack(fill="x", pady=(0, 8))
        self.vtype_cb.bind("<<ComboboxSelected>>", self._on_vtype_change)

        # Scan type
        ttk.Label(pane, text="Scan Type").pack(anchor="w")
        self.scan_type_var = tk.StringVar(value="Exact Value")
        self.scan_type_cb = ttk.Combobox(
            pane, textvariable=self.scan_type_var,
            values=SCAN_TYPES_FIRST, state="readonly", width=16)
        self.scan_type_cb.pack(fill="x", pady=(0, 8))
        self.scan_type_var.trace("w", lambda *_: self._on_scan_type_change())

        # Value 1
        ttk.Label(pane, text="Value").pack(anchor="w")
        self.value_var = tk.StringVar()
        self.value_entry = ttk.Entry(pane, textvariable=self.value_var, width=18)
        self.value_entry.pack(fill="x", pady=(0, 4))
        self.value_entry.bind("<Return>", lambda _: self._do_scan())

        # Value 2 (Between only)
        self.value2_label = ttk.Label(pane, text="Value 2 (upper bound)")
        self.value2_var = tk.StringVar()
        self.value2_entry = ttk.Entry(pane, textvariable=self.value2_var, width=18)

        ttk.Separator(pane, orient="horizontal").pack(fill="x", pady=8)

        self.first_scan_btn = ttk.Button(
            pane, text="First Scan", style="Accent.TButton",
            command=self._first_scan, state="disabled")
        self.first_scan_btn.pack(fill="x", pady=2)

        self.next_scan_btn = ttk.Button(
            pane, text="Next Scan / Filter",
            command=self._next_scan, state="disabled")
        self.next_scan_btn.pack(fill="x", pady=2)

        self.reset_btn = ttk.Button(
            pane, text="Reset Scan",
            command=self._reset_scan, state="disabled")
        self.reset_btn.pack(fill="x", pady=2)

        ttk.Separator(pane, orient="horizontal").pack(fill="x", pady=8)

        self.result_count_lbl = ttk.Label(pane, text="Results: —",
                                           foreground=ACCENT,
                                           font=("Segoe UI", 9, "bold"))
        self.result_count_lbl.pack(anchor="w")

        self.progress_var = tk.DoubleVar()
        self.progress_bar = ttk.Progressbar(
            pane, variable=self.progress_var, maximum=100)
        self.progress_bar.pack(fill="x", pady=(6, 2))

        self.progress_lbl = ttk.Label(pane, text="", foreground=MUTED,
                                       font=("Segoe UI", 8))
        self.progress_lbl.pack(anchor="w")

    def _build_right_panel(self, parent):
        nb = ttk.Notebook(parent)
        nb.pack(side="left", fill="both", expand=True)

        self._build_results_tab(nb)
        self._build_watchlist_tab(nb)
        self._build_help_tab(nb)

    def _build_results_tab(self, nb):
        frame = ttk.Frame(nb)
        nb.add(frame, text="  Results  ")

        # Toolbar above tree
        toolbar = ttk.Frame(frame)
        toolbar.pack(fill="x", padx=4, pady=(4, 2))
        ttk.Button(toolbar, text="Add Selected →",
                   command=self._add_selected_to_watchlist).pack(side="left", padx=2)
        ttk.Button(toolbar, text="Add All →",
                   command=self._add_all_to_watchlist).pack(side="left", padx=2)
        ttk.Button(toolbar, text="Refresh Values",
                   command=self._refresh_result_values).pack(side="right", padx=2)
        self.show_hex_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(toolbar, text="Hex addresses",
                        variable=self.show_hex_var,
                        command=self._repopulate_results).pack(side="right", padx=4)

        # Tree
        tree_frame = ttk.Frame(frame)
        tree_frame.pack(fill="both", expand=True, padx=4, pady=(0, 4))

        cols = ("address", "value", "prev", "type")
        self.results_tree = ttk.Treeview(
            tree_frame, columns=cols, show="headings", selectmode="extended")
        self.results_tree.heading("address", text="Address")
        self.results_tree.heading("value",   text="Current Value")
        self.results_tree.heading("prev",    text="Previous Value")
        self.results_tree.heading("type",    text="Type")
        self.results_tree.column("address", width=160, anchor="center")
        self.results_tree.column("value",   width=130, anchor="center")
        self.results_tree.column("prev",    width=130, anchor="center")
        self.results_tree.column("type",    width=80,  anchor="center")

        vsb = ttk.Scrollbar(tree_frame, orient="vertical",
                             command=self.results_tree.yview)
        self.results_tree.configure(yscrollcommand=vsb.set)
        self.results_tree.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")

        self.results_tree.bind("<Double-1>", lambda _: self._add_selected_to_watchlist())
        self.results_tree.bind("<Return>",   lambda _: self._quick_write_result())

    def _build_watchlist_tab(self, nb):
        frame = ttk.Frame(nb)
        nb.add(frame, text="  Watchlist  ")

        toolbar = ttk.Frame(frame)
        toolbar.pack(fill="x", padx=4, pady=(4, 2))
        ttk.Button(toolbar, text="Write Value",
                   command=self._write_watch_value).pack(side="left", padx=2)
        ttk.Button(toolbar, text="Toggle Freeze",
                   command=self._toggle_freeze).pack(side="left", padx=2)
        ttk.Button(toolbar, text="Remove Selected",
                   command=self._remove_watch).pack(side="left", padx=2)
        ttk.Button(toolbar, text="Add Address…",
                   command=self._add_watch_manual).pack(side="right", padx=2)

        tree_frame = ttk.Frame(frame)
        tree_frame.pack(fill="both", expand=True, padx=4, pady=(0, 4))

        cols = ("address", "description", "type", "value", "freeze")
        self.watch_tree = ttk.Treeview(
            tree_frame, columns=cols, show="headings", selectmode="extended")
        self.watch_tree.heading("address",     text="Address")
        self.watch_tree.heading("description", text="Description")
        self.watch_tree.heading("type",        text="Type")
        self.watch_tree.heading("value",       text="Current Value")
        self.watch_tree.heading("freeze",      text="Freeze")
        self.watch_tree.column("address",     width=140, anchor="center")
        self.watch_tree.column("description", width=200)
        self.watch_tree.column("type",        width=75,  anchor="center")
        self.watch_tree.column("value",       width=130, anchor="center")
        self.watch_tree.column("freeze",      width=60,  anchor="center")

        vsb = ttk.Scrollbar(tree_frame, orient="vertical",
                             command=self.watch_tree.yview)
        self.watch_tree.configure(yscrollcommand=vsb.set)
        self.watch_tree.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")

        self.watch_tree.bind("<Double-1>", self._on_watch_double_click)

    def _build_help_tab(self, nb):
        frame = ttk.Frame(nb)
        nb.add(frame, text="  How To Use  ")

        text = tk.Text(frame, bg=SURFACE, fg=FG, wrap="word",
                       font=("Segoe UI", 9), relief="flat",
                       padx=16, pady=12, state="normal")
        text.pack(fill="both", expand=True)
        text.insert("end", HELP_TEXT)
        text.configure(state="disabled")

    # ── Process management ────────────────────────────────────────────────────

    def _refresh_procs(self):
        self.proc_picker.set_processes(list_processes())

    def _toggle_attach(self):
        if self.proc_handle:
            self._detach()
        else:
            self._attach()

    def _attach(self):
        pid  = self.proc_picker.selected_pid
        name = self.proc_picker.selected_name
        if pid is None:
            messagebox.showwarning(
                "No process selected",
                "Click a process in the dropdown list to select it first.")
            return
        try:
            self.proc_handle = ProcessHandle(pid)
            self.scanner = Scanner(self.proc_handle)
        except OSError as e:
            messagebox.showerror("Attach failed", str(e))
            return
        self.attach_btn.configure(text="Detach")
        self.status_lbl.configure(
            text=f"Attached: {name}  (PID {pid})", foreground=GREEN)
        self.first_scan_btn.configure(state="normal")
        self.reset_btn.configure(state="normal")

    def _detach(self):
        self._cancel_scan = True
        if self.proc_handle:
            self.proc_handle.close()
            self.proc_handle = None
        self.scanner = None
        self.attach_btn.configure(text="Attach")
        self.status_lbl.configure(text="Not attached", foreground=RED)
        for btn in (self.first_scan_btn, self.next_scan_btn, self.reset_btn):
            btn.configure(state="disabled")
        self.result_count_lbl.configure(text="Results: —")
        self.results_tree.delete(*self.results_tree.get_children())

    # ── Scan controls ─────────────────────────────────────────────────────────

    def _restore_combos(self):
        """Re-assert displayed text on readonly comboboxes.
        Clam theme blanks them whenever their values list is updated or
        update_idletasks() triggers a redraw that resets the selection index."""
        self.vtype_cb.set(self.vtype_var.get())
        self.scan_type_cb.set(self.scan_type_var.get())

    def _on_vtype_change(self, *_):
        pass  # vtype read fresh each scan

    def _on_scan_type_change(self):
        if self.scan_type_var.get() == "Between":
            self.value2_label.pack(anchor="w", pady=(4, 0))
            self.value2_entry.pack(fill="x", pady=(0, 4))
        else:
            self.value2_label.pack_forget()
            self.value2_entry.pack_forget()

    def _do_scan(self):
        if self.scanner and self.scanner.is_first_scan:
            self._first_scan()
        else:
            self._next_scan()

    def _first_scan(self):
        self._run_scan(first=True)

    def _next_scan(self):
        self._run_scan(first=False)

    def _run_scan(self, first):
        if not self.scanner:
            return
        if self._scan_thread and self._scan_thread.is_alive():
            self._cancel_scan = True   # signal running scan to stop
            return

        vtype     = self.vtype_var.get()
        scan_type = self.scan_type_var.get()
        val_text  = self.value_var.get().strip()
        val2_text = self.value2_var.get().strip()

        needs_value = scan_type not in (
            "Changed", "Unchanged", "Increased", "Decreased"
        )
        if needs_value and not val_text:
            messagebox.showwarning("Missing value", "Enter a value to search for.")
            return
        if scan_type == "Between" and not val2_text:
            messagebox.showwarning("Missing value", "Enter both values for Between scan.")
            return

        self._cancel_scan = False
        for btn in (self.first_scan_btn, self.next_scan_btn, self.reset_btn):
            btn.configure(state="disabled")
        self.progress_var.set(0)

        def progress_cb(done, total):
            if total:
                def _update(d=done, t=total):
                    self.progress_var.set(d / t * 100)
                    self.progress_lbl.configure(text=f"Region {d}/{t}")
                    self._restore_combos()
                self.after(0, _update)

        def worker():
            try:
                if first:
                    self.scanner.first_scan(
                        val_text, vtype, scan_type, val2_text,
                        progress_cb, lambda: self._cancel_scan)
                else:
                    self.scanner.next_scan(
                        val_text, vtype, scan_type, val2_text,
                        progress_cb, lambda: self._cancel_scan)
            except ValueError as e:
                self.after(0, lambda: messagebox.showerror("Scan error", str(e)))
            finally:
                self.after(0, self._scan_done)

        self._scan_thread = threading.Thread(target=worker, daemon=True)
        self._scan_thread.start()

    def _scan_done(self):
        count = len(self.scanner.results) if self.scanner else 0
        if count > 50_000:
            color = RED
        elif count > 1_000:
            color = YELLOW
        else:
            color = GREEN
        self.result_count_lbl.configure(
            text=f"Results: {count:,}", foreground=color)
        self.progress_lbl.configure(text="Done")
        self.progress_var.set(100)

        self._repopulate_results()

        if self.proc_handle:
            self.first_scan_btn.configure(state="normal")
            self.reset_btn.configure(state="normal")
        if self.scanner and not self.scanner.is_first_scan:
            self.next_scan_btn.configure(state="normal")
            self.scan_type_cb.configure(values=SCAN_TYPES_NEXT)
        self._restore_combos()

    def _reset_scan(self):
        if self.scanner:
            self.scanner.reset()
        self.results_tree.delete(*self.results_tree.get_children())
        self.result_count_lbl.configure(text="Results: —")
        self.progress_var.set(0)
        self.progress_lbl.configure(text="")
        self.next_scan_btn.configure(state="disabled")
        self.scan_type_cb.configure(values=SCAN_TYPES_FIRST)
        self.scan_type_var.set("Exact Value")
        self._restore_combos()

    # ── Results display ───────────────────────────────────────────────────────

    DISPLAY_LIMIT = 2000  # cap shown rows for UI performance

    def _repopulate_results(self):
        self.results_tree.delete(*self.results_tree.get_children())
        if not self.scanner:
            return
        vtype  = self.vtype_var.get()
        use_hex = self.show_hex_var.get()
        results = self.scanner.results[:self.DISPLAY_LIMIT]

        for r in results:
            addr_str = f"0x{r.address:016X}" if use_hex else str(r.address)
            cur  = self.scanner.unpack(r.value,      vtype)
            prev = self.scanner.unpack(r.prev_value, vtype)
            self.results_tree.insert(
                "", "end", iid=str(r.address),
                values=(addr_str, cur, prev, vtype))

        hidden = len(self.scanner.results) - len(results)
        if hidden > 0:
            self.results_tree.insert(
                "", "end",
                values=(f"… {hidden:,} more (narrow down the search)", "", "", ""))

    def _refresh_result_values(self):
        if not (self.scanner and self.proc_handle):
            return
        vtype = self.vtype_var.get()
        _, size = VALUE_TYPES.get(vtype, (None, None))
        if size is None:
            return
        for r in self.scanner.results[:self.DISPLAY_LIMIT]:
            data = self.proc_handle.read(r.address, size)
            if data:
                r.prev_value = r.value
                r.value = data
        self._repopulate_results()

    def _quick_write_result(self):
        """Write a value to selected result addresses directly from the results list."""
        sel = self.results_tree.selection()
        if not sel or not self.proc_handle:
            return
        vtype = self.vtype_var.get()
        val_str = simpledialog.askstring(
            "Write Value", f"New {vtype} value for {len(sel)} address(es):",
            parent=self)
        if val_str is None:
            return
        for iid in sel:
            try:
                addr = int(iid)
                raw = self.scanner.pack(val_str, vtype)
                self.proc_handle.write(addr, raw)
            except (ValueError, TypeError):
                pass

    # ── Watchlist actions ─────────────────────────────────────────────────────

    def _add_selected_to_watchlist(self):
        sel = self.results_tree.selection()
        if not sel:
            return
        vtype = self.vtype_var.get()
        added = 0
        for iid in sel:
            try:
                addr = int(iid)
            except ValueError:
                continue
            if not any(w.address == addr for w in self.watchlist):
                self.watchlist.append(WatchEntry(addr, f"0x{addr:X}", vtype))
                added += 1
        if added:
            self._refresh_watchlist()

    def _add_all_to_watchlist(self):
        if not self.scanner:
            return
        count = len(self.scanner.results)
        if count > 200:
            if not messagebox.askyesno(
                    "Confirm", f"Add all {count:,} addresses to watchlist?"):
                return
        vtype = self.vtype_var.get()
        for r in self.scanner.results:
            if not any(w.address == r.address for w in self.watchlist):
                self.watchlist.append(WatchEntry(r.address, f"0x{r.address:X}", vtype))
        self._refresh_watchlist()

    def _refresh_watchlist(self):
        self.watch_tree.delete(*self.watch_tree.get_children())
        for i, w in enumerate(self.watchlist):
            cur_str = self._read_watch_value(w)
            freeze_str = "FROZEN" if w.frozen else ""
            self.watch_tree.insert(
                "", "end", iid=str(i),
                values=(f"0x{w.address:016X}", w.description,
                        w.vtype, cur_str, freeze_str))

    def _read_watch_value(self, w):
        if not self.proc_handle:
            return "—"
        fmt, size = VALUE_TYPES.get(w.vtype, (None, None))
        if size is None:
            return "—"
        data = self.proc_handle.read(w.address, size)
        if data is None:
            return "?? (invalid)"
        return self.scanner.unpack(data, w.vtype) if self.scanner else "—"

    def _on_watch_double_click(self, event):
        sel = self.watch_tree.selection()
        if not sel:
            return
        idx = int(sel[0])
        w = self.watchlist[idx]
        self._edit_watch_entry(w, idx)

    def _edit_watch_entry(self, w, idx):
        dlg = tk.Toplevel(self)
        dlg.title("Edit Watchlist Entry")
        dlg.geometry("340x220")
        dlg.configure(bg=BG)
        dlg.grab_set()
        dlg.resizable(False, False)

        pad = {"padx": 14, "pady": (0, 6)}

        ttk.Label(dlg, text=f"Address:  0x{w.address:X}",
                  foreground=ACCENT).pack(anchor="w", padx=14, pady=(14, 6))

        ttk.Label(dlg, text="Description:").pack(anchor="w", **pad)
        desc_var = tk.StringVar(value=w.description)
        ttk.Entry(dlg, textvariable=desc_var).pack(fill="x", padx=14, pady=(0, 8))

        ttk.Label(dlg, text="Write new value (leave blank to skip):").pack(
            anchor="w", **pad)
        val_var = tk.StringVar()
        val_entry = ttk.Entry(dlg, textvariable=val_var)
        val_entry.pack(fill="x", padx=14, pady=(0, 8))
        val_entry.focus_set()

        def apply():
            w.description = desc_var.get()
            val_str = val_var.get().strip()
            if val_str and self.proc_handle and self.scanner:
                try:
                    raw = self.scanner.pack(val_str, w.vtype)
                    ok = self.proc_handle.write(w.address, raw)
                    if w.frozen:
                        w.freeze_value = raw
                    if not ok:
                        messagebox.showerror("Write failed",
                                             "Could not write to address.\n"
                                             "The address may no longer be valid.")
                        return
                except ValueError as e:
                    messagebox.showerror("Invalid value", str(e))
                    return
            self._refresh_watchlist()
            dlg.destroy()

        val_entry.bind("<Return>", lambda _: apply())
        ttk.Button(dlg, text="Apply", style="Accent.TButton",
                   command=apply).pack(pady=4)

    def _write_watch_value(self):
        sel = self.watch_tree.selection()
        if not sel or not self.proc_handle or not self.scanner:
            return
        first_idx = int(sel[0])
        w = self.watchlist[first_idx]
        val_str = simpledialog.askstring(
            "Write Value",
            f"New {w.vtype} value for {len(sel)} address(es):",
            parent=self)
        if val_str is None:
            return
        for s in sel:
            entry = self.watchlist[int(s)]
            try:
                raw = self.scanner.pack(val_str, entry.vtype)
                self.proc_handle.write(entry.address, raw)
                if entry.frozen:
                    entry.freeze_value = raw
            except ValueError as e:
                messagebox.showerror("Invalid value", str(e))
                return
        self._refresh_watchlist()

    def _toggle_freeze(self):
        sel = self.watch_tree.selection()
        if not sel or not self.proc_handle:
            return
        for s in sel:
            w = self.watchlist[int(s)]
            w.frozen = not w.frozen
            if w.frozen:
                fmt, size = VALUE_TYPES.get(w.vtype, (None, None))
                if size:
                    data = self.proc_handle.read(w.address, size)
                    if data:
                        w.freeze_value = data
        self._refresh_watchlist()

    def _remove_watch(self):
        sel = self.watch_tree.selection()
        if not sel:
            return
        for s in sorted(sel, key=int, reverse=True):
            del self.watchlist[int(s)]
        self._refresh_watchlist()

    def _add_watch_manual(self):
        dlg = tk.Toplevel(self)
        dlg.title("Add Address Manually")
        dlg.geometry("320x190")
        dlg.configure(bg=BG)
        dlg.grab_set()
        dlg.resizable(False, False)

        ttk.Label(dlg, text="Address  (hex, e.g.  0x1A2B3C4D):").pack(
            padx=14, pady=(14, 2), anchor="w")
        addr_var = tk.StringVar()
        addr_entry = ttk.Entry(dlg, textvariable=addr_var)
        addr_entry.pack(fill="x", padx=14)
        addr_entry.focus_set()

        ttk.Label(dlg, text="Value Type:").pack(padx=14, pady=(10, 2), anchor="w")
        vt_var = tk.StringVar(value="Int32")
        ttk.Combobox(dlg, textvariable=vt_var,
                     values=list(VALUE_TYPES.keys()),
                     state="readonly").pack(fill="x", padx=14)

        def add():
            try:
                addr = int(addr_var.get(), 0)
            except ValueError:
                messagebox.showerror("Invalid address",
                                     "Enter a valid integer or hex address.")
                return
            self.watchlist.append(WatchEntry(addr, f"0x{addr:X}", vt_var.get()))
            self._refresh_watchlist()
            dlg.destroy()

        addr_entry.bind("<Return>", lambda _: add())
        ttk.Button(dlg, text="Add", style="Accent.TButton",
                   command=add).pack(pady=10)

    # ── Freeze loop ───────────────────────────────────────────────────────────

    def _start_freeze_loop(self):
        self._freeze_running = True

        def loop():
            while self._freeze_running:
                if self.proc_handle:
                    for w in list(self.watchlist):
                        if w.frozen and w.freeze_value:
                            try:
                                self.proc_handle.write(w.address, w.freeze_value)
                            except Exception:
                                pass
                time.sleep(0.05)

        threading.Thread(target=loop, daemon=True).start()

    # ── Cleanup ───────────────────────────────────────────────────────────────

    def _on_close(self):
        self._freeze_running = False
        self._cancel_scan = True
        if self.proc_handle:
            self.proc_handle.close()
        self.destroy()


# ── Help text ──────────────────────────────────────────────────────────────────

HELP_TEXT = """\
QUICK START — Heroes of Might and Magic 3

1.  Launch HoMM3, start a game, and note your current resource amount (e.g. 10 wood).

2.  Click Refresh, type "heroes" in the filter box, select heroes3.exe, click Attach.
    (Run this tool as Administrator if Attach fails.)

3.  Set Value Type to Int32, Scan Type to Exact Value.
    Enter 10 in the Value field and click First Scan.
    Wait for the scan to finish — you may get thousands of results.

4.  Alt-Tab back to HoMM3 and spend or gain some wood (e.g. now you have 7).

5.  Return here, change the Value to 7, click Next Scan / Filter.
    Repeat until you have only a handful of addresses left.

6.  Double-click an address to add it to the Watchlist.

7.  In the Watchlist tab, double-click the entry and type a new value (e.g. 9999).
    Click Apply — your resource is now changed in the running game.

8.  Tick Freeze to lock the value so the game can't reduce it.

─────────────────────────────────────────────────

SCAN TYPES

  First scan only:
    Exact Value    — find addresses containing exactly your number
    Greater Than   — larger than input
    Less Than      — smaller than input
    Between        — within a range (fill both Value fields)

  After first scan (narrowing down):
    Changed        — value changed since last scan (no input needed)
    Unchanged      — value did not change
    Increased      — any increase
    Decreased      — any decrease
    Increased By   — increased by exactly N
    Decreased By   — decreased by exactly N

─────────────────────────────────────────────────

TIPS

• HoMM3 resources are Int32. Gold is stored separately per town and as a total.
• If you still have too many results after filtering, use "Changed / Unchanged"
  while doing nothing in-game (Unchanged) or doing one action (Changed).
• The Freeze feature re-writes the value every 50 ms — good for gold/resources,
  but use with care on values the game validates server-side.
• Results are capped at 2,000 displayed rows; the full list is still used for
  Next Scan / Filter.
• Enter addresses in hex (0x1A2B3C4D) when adding manually.
"""


# ── Entry point ────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    app = MemoryEditorApp()
    app.mainloop()
