# Memory Editor

A Windows process memory scanner and editor with a dark-themed GUI. Built in Python with no third-party dependencies — just the standard library and the Windows API via `ctypes`.

Originally written for modding single-player games like **Heroes of Might and Magic 3**, but works with any Windows process.

![Python](https://img.shields.io/badge/python-3.6%2B-blue) ![Platform](https://img.shields.io/badge/platform-Windows-lightgrey) ![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)

---

## Features

- **Searchable process picker** — type to filter by name, processes with multiple instances (e.g. Chrome tabs) are grouped into expandable nodes
- **Value types** — Int8, UInt8, Int16, UInt16, Int32, UInt32, Int64, UInt64, Float, Double, String
- **First scan** — Exact Value, Greater Than, Less Than, Between
- **Next scan / filter** — all of the above, plus Changed, Unchanged, Increased, Decreased, Increased By, Decreased By
- **Watchlist** — pin addresses across sessions, edit descriptions, write new values
- **Freeze** — re-writes a value every 50 ms so the game cannot reduce it
- **Add addresses manually** — if you already know the address from a guide or a previous session
- **Hex / decimal address display** toggle
- **Thread-safe scanning** — UI stays responsive during long scans, cancel any time

---

## Requirements

- Python 3.6 or newer
- Windows (uses `kernel32` via `ctypes`)
- **Run as Administrator** — reading and writing another process's memory requires elevated privileges

---

## Usage

```
python memory_editor.py
```

### Basic workflow (HoMM3 example)

1. Launch Heroes of Might and Magic 3 and start a game. Note your current resource amount, e.g. **10 wood**.
2. Open Memory Editor as Administrator.
3. Type `heroes` in the process field, select `heroes3.exe`, click **Attach**.
4. Set **Value Type** → `Int32`, **Scan Type** → `Exact Value`, enter `10`, click **First Scan**.
5. Alt-Tab back to HoMM3, spend some wood (now you have, say, **7**).
6. Return to Memory Editor, change Value to `7`, click **Next Scan / Filter**.
7. Repeat until a handful of addresses remain.
8. Double-click an address to add it to the **Watchlist**.
9. Double-click the watchlist entry, enter `9999`, click **Apply** — resource updated instantly.
10. Tick **Freeze** to lock the value permanently.

---

## Scan types reference

| Scan type | First scan | Next scan |
|-----------|:----------:|:---------:|
| Exact Value | ✓ | ✓ |
| Greater Than | ✓ | ✓ |
| Less Than | ✓ | ✓ |
| Between | ✓ | ✓ |
| Changed | — | ✓ |
| Unchanged | — | ✓ |
| Increased | — | ✓ |
| Decreased | — | ✓ |
| Increased By N | — | ✓ |
| Decreased By N | — | ✓ |

---

## Tips

- **Too many results?** Use *Unchanged* while doing nothing in-game, then *Changed* after taking one action. Repeat until you narrow it down.
- **Aligned scan** — numeric types are scanned on their natural alignment boundary (e.g. Int32 every 4 bytes). This is faster and matches how games store values.
- **Results cap** — up to 2,000 addresses are shown in the list, but the full result set is always used for the next filter pass.
- **String type** — byte-aligned scan, exact match only. Useful for finding fixed-length text buffers.
- **Freeze** re-writes at 50 ms intervals. Use with care on values the game validates server-side or recalculates each tick.

---

## Architecture

| Component | Description |
|-----------|-------------|
| `ProcessHandle` | Wraps `OpenProcess` / `ReadProcessMemory` / `WriteProcessMemory` / `VirtualQueryEx` |
| `Scanner` | First scan (walks all readable regions) and next scan (filters existing address list) |
| `ProcessPicker` | Custom ttk widget — Entry + popup Treeview with grouped process nodes |
| `MemoryEditorApp` | Main `tk.Tk` window, scan panel, results tab, watchlist tab |

Scanning runs on a background thread. Progress updates and scan completion are scheduled back to the main thread via `self.after()`.

---

## Limitations

- **Windows only** — uses Win32 API (`kernel32.dll`)
- **64-bit processes** — addresses are displayed as 16-digit hex. Works on both 32-bit and 64-bit target processes.
- **No pointer chain following** — finds direct addresses only; if the game moves data between sessions you'll need to scan again
- **No anti-cheat bypass** — intended for single-player games with no anti-cheat
- **Administrator required** — standard user accounts cannot open handles to other processes with VM read/write access

---

## License

MIT
