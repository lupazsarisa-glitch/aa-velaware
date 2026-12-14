#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CasX Guard — immediate Roblox cleanup and RAM recovery."""

from __future__ import annotations

import argparse
import ctypes
import json
import os
import re
import sys
import time

APP = "CasX Guard"


def _app_dir() -> str:
    """Folder of the .exe when frozen (onefile would otherwise point at %TEMP%)."""
    if getattr(sys, "frozen", False):
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.abspath(__file__))


def _data_dir() -> str:
    """log เก็บนอกโฟลเดอร์ลูกค้า ไม่ทิ้งขยะไว้ข้าง .exe"""
    base = os.environ.get("LOCALAPPDATA")
    folder = os.path.join(base, "CasX") if base else _app_dir()
    try:
        os.makedirs(folder, exist_ok=True)
    except OSError:
        return _app_dir()
    return folder


LOG_PATH = os.path.join(_data_dir(), "casx_guard.log")
STATE_PATH = os.path.join(_data_dir(), "guard_state.json")

PLAYER_EXE = "robloxplayerbeta.exe"
CRASH_EXE = "robloxcrashhandler.exe"
GUARD_VERSION = "1.2"

# ทุกชื่อที่ Roblox ใช้เป็น "CrashHandler": ตัวรายงานแครชของไคลเอนต์ + ตัว crash pad
# ที่เกาะอยู่เบื้องหลัง (ทั้งคู่ไม่มีหน้าต่างและไม่มีประโยชน์เมื่อค้าง)
CRASH_PAD_EXE = "crashpad_handler.exe"

PROCESS_TERMINATE = 0x0001
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PROCESS_SET_QUOTA = 0x0100
PROCESS_QUERY_INFORMATION = 0x0400
SYNCHRONIZE = 0x00100000
STILL_ACTIVE = 259
TH32CS_SNAPPROCESS = 0x00000002
FILETIME_EPOCH_OFFSET = 11644473600

FATAL_CODES = frozenset({
    "256", "265", "267", "268", "273",
    "277", "278", "279", "524" 
})

CODE_RE = re.compile(r"error\s*code[:\s]*(\d{2,4})", re.I)

DISCONNECT_RE = re.compile(
    r"disconnect(?:ed|ion|ing)"
    r"|disconnect reason"
    r"|\bkicked\b"
    r"|left the game"
    r"|lost connection"
    r"|connection (?:lost|closed|reset)"
    r"|server (?:closed|shutting down|shutdown)"
    r"|same account launched experience from different device"
    r"|reconnect if you prefer to use this device",
    re.I,
)

JOIN_RE = re.compile(
    r"! joining game"
    r"|joining game '"
    r"|handshake complete"
    r"|connection accepted"
    r"|connected to server"
    r"|reconnected"
    r"|gamejoinloadtime"
    r"|game join complete",
    re.I,
)

# เส้นที่ "Disconnected" แต่ไม่ใช่เกมหลุด: SignalR/websocket ของหน้าเว็บในตัวเกม
# (เจอทุกครั้งที่เปิดจอ ถือเป็น error ปกติ) — เคยทำให้ guard ปิดจอที่ยังเล่นดีอยู่
IGNORE_RE = re.compile(
    r"SignalR"
    r"|websocket error"
    r"|web socket error"
    r"|ID:\s*\d+\s+Disconnected"
    r"|DataStore"
    r"|HttpRequest",
    re.I,
)

# หน้าจอ Join Error (Error Code: 529) ไม่เขียนอะไรลง log เลย จึงต้องดูจากภาพหน้าต่าง:
# ไคลเอนต์ที่ไม่เคยต่อเซิร์ฟเวอร์ได้ + ภาพนิ่งมืดสนิท = ค้างอยู่ที่กล่อง error
JOIN_START_RE = re.compile(
    r"! joining game"
    r"|joining game '"
    r"|gamejoinloadtime",
    re.I,
)

JOIN_OK_RE = re.compile(
    r"connection accepted"
    r"|handshake complete"
    r"|reconnected"
    r"|game join complete",
    re.I,
)

STUCK_JOIN_GRACE = 75.0     # ไคลเอนต์ที่ยังไม่เข้าเซิร์ฟเวอร์ได้ภายในเวลานี้ = น่าสงสัย
STUCK_SCREEN_LOOKS = 3      # ต้องเห็นภาพนิ่งมืดสนิทติดกันหลายรอบก่อนปิด
STUCK_SAMPLES_PER_PASS = 2  # อ่านภาพกี่จอต่อรอบ (วนไปเรื่อย ๆ ไม่ให้หนักเครื่อง)
JOIN_STATE_SECONDS = 10.0   # อ่าน log ซ้ำทุกกี่วินาทีต่อจอ
CAPTURE_STEP = 9
FLAT_SCREEN_DARK = 0.80
FLAT_SCREEN_SHADES = 28
FLAT_SCREEN_MOTION = 0.5

NO_WINDOW_LOOKS = 3
LOG_READ_LIMIT = 4 * 1024 * 1024
RAM_THRESHOLD = 25.0


# ------------------------------------------------------------
# Windows API
# ------------------------------------------------------------

def _win():
    from ctypes import wintypes
    return ctypes, wintypes


def pids_named(names) -> set[int]:
    if os.name != "nt":
        return set()

    try:
        ctypes, wintypes = _win()
        kernel32 = ctypes.windll.kernel32

        class PROCESSENTRY32(ctypes.Structure):
            _fields_ = [
                ("dwSize", wintypes.DWORD),
                ("cntUsage", wintypes.DWORD),
                ("th32ProcessID", wintypes.DWORD),
                ("th32DefaultHeapID", ctypes.POINTER(ctypes.c_ulong)),
                ("th32ModuleID", wintypes.DWORD),
                ("cntThreads", wintypes.DWORD),
                ("th32ParentProcessID", wintypes.DWORD),
                ("pcPriClassBase", ctypes.c_long),
                ("dwFlags", wintypes.DWORD),
                ("szExeFile", ctypes.c_char * 260),
            ]

        wanted = {n.lower() for n in names}
        found = set()

        snapshot = kernel32.CreateToolhelp32Snapshot(
            TH32CS_SNAPPROCESS, 0
        )

        if snapshot in (0, -1):
            return found

        try:
            entry = PROCESSENTRY32()
            entry.dwSize = ctypes.sizeof(PROCESSENTRY32)

            more = kernel32.Process32First(
                snapshot, ctypes.byref(entry)
            )

            while more:
                name = entry.szExeFile.decode(
                    "mbcs", errors="ignore"
                ).lower()

                if name in wanted:
                    found.add(int(entry.th32ProcessID))

                more = kernel32.Process32Next(
                    snapshot, ctypes.byref(entry)
                )

        finally:
            kernel32.CloseHandle(snapshot)

        return found

    except Exception:
        return set()


def _image_path(pid: int) -> str:
    """Full image path of a process (empty when it cannot be opened)."""
    if os.name != "nt" or not pid:
        return ""

    try:
        ctypes, wintypes = _win()
        kernel32 = ctypes.windll.kernel32
        kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL

        handle = kernel32.OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION,
            False,
            int(pid)
        )

        if not handle:
            return ""

        try:
            buffer = ctypes.create_unicode_buffer(1024)
            size = wintypes.DWORD(len(buffer))

            if not kernel32.QueryFullProcessImageNameW(
                handle, 0, buffer, ctypes.byref(size)
            ):
                return ""

            return buffer.value.lower()

        finally:
            kernel32.CloseHandle(handle)

    except Exception:
        return ""


def _process_table() -> list[tuple[int, int, str, str]]:
    """(pid, parent pid, exe name, image path) — all lower-case names."""
    if os.name != "nt":
        return []

    rows: list[tuple[int, int, str, str]] = []

    try:
        ctypes, wintypes = _win()
        kernel32 = ctypes.windll.kernel32

        class PROCESSENTRY32(ctypes.Structure):
            _fields_ = [
                ("dwSize", wintypes.DWORD),
                ("cntUsage", wintypes.DWORD),
                ("th32ProcessID", wintypes.DWORD),
                ("th32DefaultHeapID", ctypes.POINTER(ctypes.c_ulong)),
                ("th32ModuleID", wintypes.DWORD),
                ("cntThreads", wintypes.DWORD),
                ("th32ParentProcessID", wintypes.DWORD),
                ("pcPriClassBase", ctypes.c_long),
                ("dwFlags", wintypes.DWORD),
                ("szExeFile", ctypes.c_char * 260),
            ]

        snapshot = kernel32.CreateToolhelp32Snapshot(
            TH32CS_SNAPPROCESS, 0
        )

        if snapshot in (0, -1):
            return rows

        try:
            entry = PROCESSENTRY32()
            entry.dwSize = ctypes.sizeof(PROCESSENTRY32)

            more = kernel32.Process32First(
                snapshot, ctypes.byref(entry)
            )

            while more:
                pid = int(entry.th32ProcessID)
                name = entry.szExeFile.decode(
                    "mbcs", errors="ignore"
                ).lower()
                path = ""

                if "crash" in name:
                    path = _image_path(pid)

                rows.append(
                    (pid, int(entry.th32ParentProcessID), name, path)
                )

                more = kernel32.Process32Next(
                    snapshot, ctypes.byref(entry)
                )

        finally:
            kernel32.CloseHandle(snapshot)

    except Exception:
        return rows

    return rows


def crash_handler_pids() -> set[int]:
    """Every leftover crash handler that belongs to Roblox.

    ``*crashhandler*`` is Roblox's own reporter, so every one of them goes.
    ``crashpad_handler.exe`` is shared with other programs (Discord, remote
    desktops), so only the copies whose path or parent chain is Roblox count.
    """
    rows = _process_table()

    if not rows:
        return set()

    names = {pid: name for pid, _parent, name, _path in rows}
    parents = {pid: parent for pid, parent, _name, _path in rows}
    found: set[int] = set()

    for pid, parent, name, path in rows:

        if "crashhandler" in name:
            found.add(pid)
            continue

        if name != CRASH_PAD_EXE:
            continue

        if "roblox" in path:
            found.add(pid)
            continue

        chain = parent

        for _hop in range(4):

            owner = names.get(chain, "")

            if not owner:
                break

            if owner.startswith("roblox"):
                found.add(pid)
                break

            chain = parents.get(chain, 0)

    return found


def process_created(pid: int) -> int:
    if os.name != "nt" or not pid:
        return 0

    try:
        ctypes, wintypes = _win()
        kernel32 = ctypes.windll.kernel32

        handle = kernel32.OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE,
            False,
            int(pid)
        )

        if not handle:
            return 0

        try:
            code = wintypes.DWORD()

            if not kernel32.GetExitCodeProcess(
                handle, ctypes.byref(code)
            ):
                return 0

            if code.value != STILL_ACTIVE:
                return 0

            created = wintypes.FILETIME()
            exited = wintypes.FILETIME()
            kernel_time = wintypes.FILETIME()
            user_time = wintypes.FILETIME()

            if not kernel32.GetProcessTimes(
                handle,
                ctypes.byref(created),
                ctypes.byref(exited),
                ctypes.byref(kernel_time),
                ctypes.byref(user_time),
            ):
                return 0

            return (
                (int(created.dwHighDateTime) << 32)
                | int(created.dwLowDateTime)
            )

        finally:
            kernel32.CloseHandle(handle)

    except Exception:
        return 0


def ticks_now() -> int:
    return int(
        (time.time() + FILETIME_EPOCH_OFFSET) * 10_000_000
    )


def client_age(created: int) -> float:
    if not created:
        return 0.0

    return max(
        0.0,
        (ticks_now() - created) / 10_000_000
    )


# ------------------------------------------------------------
# Immediate process termination
# ------------------------------------------------------------

def close_client(pid: int, wait: float = 0.0) -> bool:
    """Terminate the selected process immediately."""

    if os.name != "nt" or not pid:
        return False

    try:
        ctypes, wintypes = _win()
        kernel32 = ctypes.windll.kernel32

        handle = kernel32.OpenProcess(
            PROCESS_TERMINATE | SYNCHRONIZE,
            False,
            int(pid)
        )

        if not handle:
            return False

        try:
            if not kernel32.TerminateProcess(handle, 1):
                return False

            kernel32.WaitForSingleObject(handle, 1000)
            return True

        finally:
            kernel32.CloseHandle(handle)

    except Exception:
        return False


# ------------------------------------------------------------
# Window picture (Join Error / stuck loading screen)
# ------------------------------------------------------------

_WIN32_READY = False


def _screen_api():
    global _WIN32_READY

    user32 = ctypes.windll.user32
    gdi32 = ctypes.windll.gdi32

    if not _WIN32_READY:
        from ctypes import wintypes

        user32.GetDC.argtypes = [wintypes.HWND]
        user32.GetDC.restype = wintypes.HDC
        user32.ReleaseDC.argtypes = [wintypes.HWND, wintypes.HDC]
        user32.PrintWindow.argtypes = [wintypes.HWND, wintypes.HDC, wintypes.UINT]
        user32.GetClientRect.argtypes = [
            wintypes.HWND, ctypes.POINTER(wintypes.RECT)
        ]
        user32.IsWindowVisible.argtypes = [wintypes.HWND]
        user32.IsIconic.argtypes = [wintypes.HWND]
        user32.GetWindowThreadProcessId.argtypes = [
            wintypes.HWND, ctypes.POINTER(wintypes.DWORD)
        ]
        gdi32.CreateCompatibleDC.argtypes = [wintypes.HDC]
        gdi32.CreateCompatibleDC.restype = wintypes.HDC
        gdi32.CreateCompatibleBitmap.argtypes = [
            wintypes.HDC, ctypes.c_int, ctypes.c_int
        ]
        gdi32.CreateCompatibleBitmap.restype = wintypes.HBITMAP
        gdi32.SelectObject.argtypes = [wintypes.HDC, wintypes.HGDIOBJ]
        gdi32.SelectObject.restype = wintypes.HGDIOBJ
        gdi32.GetDIBits.argtypes = [
            wintypes.HDC,
            wintypes.HBITMAP,
            wintypes.UINT,
            wintypes.UINT,
            ctypes.c_void_p,
            ctypes.c_void_p,
            wintypes.UINT,
        ]
        gdi32.DeleteObject.argtypes = [wintypes.HGDIOBJ]
        gdi32.DeleteDC.argtypes = [wintypes.HDC]

        _WIN32_READY = True

    return user32, gdi32


def window_look(pid: int):
    """(สัดส่วนสีมืด, จำนวนเฉดสี, พิกเซลตัวอย่าง) ของหน้าต่างที่ใหญ่สุดของจอนี้"""

    if os.name != "nt" or not pid:
        return None

    try:
        ctypes, wintypes = _win()
        user32, gdi32 = _screen_api()

        handles = []
        callback_type = ctypes.WINFUNCTYPE(
            wintypes.BOOL, wintypes.HWND, wintypes.LPARAM
        )

        def visit(hwnd, _param):

            owner = wintypes.DWORD()

            user32.GetWindowThreadProcessId(
                hwnd, ctypes.byref(owner)
            )

            if (
                owner.value == pid
                and user32.IsWindowVisible(hwnd)
                and not user32.IsIconic(hwnd)
            ):
                handles.append(hwnd)

            return True

        user32.EnumWindows(callback_type(visit), 0)

        hwnd, area = 0, 0

        for handle in handles:

            rect = wintypes.RECT()

            if not user32.GetClientRect(handle, ctypes.byref(rect)):
                continue

            size = int(rect.right - rect.left) * int(rect.bottom - rect.top)

            if size > area:
                hwnd, area = handle, size

        if not hwnd or area < 40 * 40:
            return None

        rect = wintypes.RECT()

        if not user32.GetClientRect(hwnd, ctypes.byref(rect)):
            return None

        width = int(rect.right - rect.left)
        height = int(rect.bottom - rect.top)

        if width < 40 or height < 40:
            return None

        class BitmapInfoHeader(ctypes.Structure):
            _fields_ = [
                ("biSize", wintypes.DWORD),
                ("biWidth", wintypes.LONG),
                ("biHeight", wintypes.LONG),
                ("biPlanes", wintypes.WORD),
                ("biBitCount", wintypes.WORD),
                ("biCompression", wintypes.DWORD),
                ("biSizeImage", wintypes.DWORD),
                ("biXPelsPerMeter", wintypes.LONG),
                ("biYPelsPerMeter", wintypes.LONG),
                ("biClrUsed", wintypes.DWORD),
                ("biClrImportant", wintypes.DWORD),
            ]

        class BitmapInfo(ctypes.Structure):
            _fields_ = [
                ("bmiHeader", BitmapInfoHeader),
                ("bmiColors", wintypes.DWORD * 3),
            ]

        info = BitmapInfo()
        info.bmiHeader.biSize = ctypes.sizeof(BitmapInfoHeader)
        info.bmiHeader.biWidth = width
        info.bmiHeader.biHeight = -height
        info.bmiHeader.biPlanes = 1
        info.bmiHeader.biBitCount = 32
        info.bmiHeader.biCompression = 0

        window_dc = user32.GetDC(hwnd)

        if not window_dc:
            return None

        memory_dc = gdi32.CreateCompatibleDC(window_dc)
        bitmap = gdi32.CreateCompatibleBitmap(window_dc, width, height)

        if not bitmap:
            gdi32.DeleteDC(memory_dc)
            user32.ReleaseDC(hwnd, window_dc)
            return None

        try:
            gdi32.SelectObject(memory_dc, bitmap)

            if not user32.PrintWindow(hwnd, memory_dc, 2):
                user32.PrintWindow(hwnd, memory_dc, 0)

            buffer = ctypes.create_string_buffer(width * height * 4)
            gdi32.GetDIBits(
                memory_dc, bitmap, 0, height, buffer, ctypes.byref(info), 0
            )
            data = buffer.raw

        finally:
            gdi32.DeleteObject(bitmap)
            gdi32.DeleteDC(memory_dc)
            user32.ReleaseDC(hwnd, window_dc)

        pixels = bytearray()
        shades = set()
        dark = 0
        total = 0

        for y in range(0, height, CAPTURE_STEP):

            row = y * width * 4

            for x in range(0, width, CAPTURE_STEP):

                at = row + x * 4
                blue = data[at]
                green = data[at + 1]
                red = data[at + 2]

                pixels += bytes((red, green, blue))

                if max(red, green, blue) < 48:
                    dark += 1

                shades.add((red >> 4, green >> 4, blue >> 4))
                total += 1

        if not total:
            return None

        return dark / total, len(shades), bytes(pixels)

    except Exception:
        return None


# ------------------------------------------------------------
# RAM management
# ------------------------------------------------------------

def get_available_ram_percent() -> float:

    class MEMORYSTATUSEX(ctypes.Structure):
        _fields_ = [
            ("dwLength", ctypes.c_ulong),
            ("dwMemoryLoad", ctypes.c_ulong),
            ("ullTotalPhys", ctypes.c_ulonglong),
            ("ullAvailPhys", ctypes.c_ulonglong),
            ("ullTotalPageFile", ctypes.c_ulonglong),
            ("ullAvailPageFile", ctypes.c_ulonglong),
            ("ullTotalVirtual", ctypes.c_ulonglong),
            ("ullAvailVirtual", ctypes.c_ulonglong),
            ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
        ]

    try:
        status = MEMORYSTATUSEX()
        status.dwLength = ctypes.sizeof(status)

        if not ctypes.windll.kernel32.GlobalMemoryStatusEx(
            ctypes.byref(status)
        ):
            return 100.0

        if not status.ullTotalPhys:
            return 100.0

        return (
            status.ullAvailPhys /
            status.ullTotalPhys * 100.0
        )

    except Exception:
        return 100.0


def trim_working_set(pid: int) -> bool:
    if os.name != "nt" or not pid:
        return False

    try:
        ctypes, wintypes = _win()
        kernel32 = ctypes.windll.kernel32
        psapi = ctypes.WinDLL("psapi", use_last_error=True)

        psapi.EmptyWorkingSet.argtypes = [wintypes.HANDLE]
        psapi.EmptyWorkingSet.restype = wintypes.BOOL

        handle = kernel32.OpenProcess(
            PROCESS_SET_QUOTA | PROCESS_QUERY_INFORMATION,
            False,
            int(pid)
        )

        if not handle:
            return False

        try:
            return bool(psapi.EmptyWorkingSet(handle))

        finally:
            kernel32.CloseHandle(handle)

    except Exception:
        return False


# ------------------------------------------------------------
# FPS lock
# ------------------------------------------------------------

def apply_fps_lock(fps: int, base: str = "") -> int:

    if fps <= 0:
        return 0

    base = base or os.path.join(
        os.environ.get("LOCALAPPDATA", ""),
        "Roblox"
    )

    folders = [
        os.path.join(base, "ClientSettings")
    ]

    try:
        for entry in os.scandir(
            os.path.join(base, "Versions")
        ):
            if entry.is_dir():
                folders.append(
                    os.path.join(entry.path, "ClientSettings")
                )

    except OSError:
        pass

    written = 0

    for folder in folders:

        path = os.path.join(
            folder, "ClientAppSettings.json"
        )

        data = {}

        if os.path.isfile(path):
            try:
                with open(path, "r", encoding="utf-8") as f:
                    loaded = json.load(f)

                data = loaded if isinstance(loaded, dict) else {}

            except (OSError, ValueError):
                data = {}

        if data.get("DFIntTaskSchedulerTargetFps") == fps:
            continue

        data["DFIntTaskSchedulerTargetFps"] = fps

        try:
            os.makedirs(folder, exist_ok=True)

            with open(path, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2)

            written += 1

        except OSError:
            continue

    return written


# ------------------------------------------------------------
# Roblox logs
# ------------------------------------------------------------

def log_dir() -> str:
    return os.path.join(
        os.environ.get("LOCALAPPDATA", ""),
        "Roblox",
        "logs"
    )


def player_logs() -> list[tuple[str, float]]:

    try:
        entries = []

        for name in os.listdir(log_dir()):

            lower = name.lower()

            if not lower.endswith(".log") or "player" not in lower:
                continue

            if "installer" in lower or "crashhandler" in lower:
                continue

            path = os.path.join(log_dir(), name)

            try:
                entries.append(
                    (path, os.path.getctime(path))
                )

            except OSError:
                continue

        entries.sort(
            key=lambda item: item[1],
            reverse=True
        )

        return entries

    except OSError:
        return []


def log_verdict(path: str) -> str:

    try:
        size = os.path.getsize(path)

        with open(path, "rb") as f:

            if size > LOG_READ_LIMIT:
                f.seek(size - LOG_READ_LIMIT)

            data = f.read()

    except OSError:
        return ""

    text = data.decode("utf-8", errors="ignore")
    cut = None

    def _line_at(position: int) -> str:
        start = text.rfind("\n", 0, position) + 1
        end = text.find("\n", position)
        return text[start:end if end != -1 else len(text)]

    for match in DISCONNECT_RE.finditer(text):
        if IGNORE_RE.search(_line_at(match.start())):
            continue      # SignalR / websocket 401 = ไม่ใช่เกมหลุด
        cut = match

    for match in CODE_RE.finditer(text):

        if (
            match.group(1) in FATAL_CODES
            and (cut is None or match.start() > cut.start())
            and not IGNORE_RE.search(_line_at(match.start()))
        ):
            cut = match

    if cut is None:
        return ""

    joined = None

    for match in JOIN_RE.finditer(text):
        joined = match

    if joined is not None and joined.start() > cut.start():
        return ""

    start = text.rfind("\n", 0, cut.start()) + 1
    end = text.find("\n", cut.end())

    line = text[
        start:end if end != -1 else len(text)
    ].strip()

    # drop the timestamp/thread prefix so the guard log shows the real message
    marker = line.find("] ")

    if marker != -1:

        line = line[marker + 2:]

    return (line or cut.group(0))[:160]


def log_state(path: str) -> str:
    """"joined" เมื่อไคลเอนต์ต่อเซิร์ฟเวอร์เกมได้แล้ว · "unjoined" เมื่อยังไม่เคยได้"""

    try:
        size = os.path.getsize(path)

        with open(path, "rb") as f:

            if size > LOG_READ_LIMIT:
                f.seek(size - LOG_READ_LIMIT)

            data = f.read()

    except OSError:
        return "unknown"

    text = data.decode("utf-8", errors="ignore")

    joined = -1

    for match in JOIN_OK_RE.finditer(text):
        joined = match.start()

    started = -1

    for match in JOIN_START_RE.finditer(text):
        started = match.start()

    if joined != -1 and joined > started:
        return "joined"

    return "unjoined"


def log_for(pid: int, created: int) -> str:

    if not created:
        return ""

    started = (
        created / 10_000_000
    ) - FILETIME_EPOCH_OFFSET

    best = ""
    best_gap = 999.0

    for path, born in player_logs():

        gap = abs(born - started)

        if born < started - 20.0 or gap > 180.0:
            continue

        if gap < best_gap:
            best = path
            best_gap = gap

    return best


# ------------------------------------------------------------
# Guard
# ------------------------------------------------------------

class Guard:

    def __init__(self, options):

        self.opt = options
        self.verdicts = {}
        self.no_window = {}
        self.fps_at = 0.0
        self.ram_low = False
        self.last_ram_report = 0.0
        self.frames = {}          # ภาพหน้าต่างล่าสุดของแต่ละจอ
        self.stuck = {}           # นับรอบที่ภาพนิ่งมืดสนิท
        self.join_cache = {}      # สถานะการเข้าเซิร์ฟเวอร์ (อ่าน log เป็นช่วง ๆ)
        self.sample_cursor = 0
        self._state_sig = ""
        self._known_sig = None
        self._restored: list[int] = []
        self._state_load()

    def report_restored(self) -> None:
        """บอกว่า pid ที่จำได้จากรอบก่อนยังอยู่ (เรียกหลังบรรทัด started)"""
        if not self._restored:
            return

        self.say(
            f"restored {len(self._restored)} client(s) from the last run: "
            + ", ".join(f"pid {pid}" for pid in sorted(self._restored))
        )

    # -------------------------------------------------------------- state file
    def _state_load(self) -> None:
        """กู้รายการ pid ที่รู้จักจากรอบก่อน — ปิด Guard แล้วเปิดใหม่ก็ไม่ลืม

        เก็บไว้ใน %LOCALAPPDATA%\\CasX\\guard_state.json (ไม่ทิ้งขยะข้างโปรแกรม)
        ไคลเอนต์ที่ปิดไปแล้วจะถูกทิ้ง ไม่เอากลับมาใช้
        """
        try:
            with open(STATE_PATH, "r", encoding="utf-8") as handle:
                data = json.load(handle)
        except (OSError, ValueError):
            return

        clients = data.get("clients") if isinstance(data, dict) else None

        if not isinstance(clients, list):
            return

        restored = []

        for item in clients:

            if not isinstance(item, dict):
                continue

            try:
                pid = int(item.get("pid") or 0)
                created = int(item.get("created") or 0)
            except (TypeError, ValueError):
                continue

            if not pid or not created:
                continue

            if process_created(pid) != created:
                continue        # คนละโปรเซสแล้ว (ปิดไปหรือ pid ถูกใช้ซ้ำ)

            key = (pid, created)
            verdict = str(item.get("verdict") or "")

            if verdict:
                self.verdicts[key] = verdict

            try:
                looks = int(item.get("no_window") or 0)
            except (TypeError, ValueError):
                looks = 0

            if looks:
                self.no_window[key] = looks

            try:
                looks = int(item.get("stuck") or 0)
            except (TypeError, ValueError):
                looks = 0

            if looks:
                self.stuck[key] = looks

            restored.append(pid)

        self._restored = restored

    def _state_save(self, players, mapping) -> None:
        """เขียนรายการ pid + สถานะของแต่ละจอลงไฟล์ (เฉพาะเมื่อมีการเปลี่ยนแปลง)"""
        clients = []

        for pid in sorted(players):

            created = process_created(pid)

            if not created:
                continue

            key = (pid, created)
            clients.append(
                {
                    "pid": pid,
                    "created": created,
                    "log": mapping.get(pid, ""),
                    "verdict": self.verdicts.get(key, ""),
                    "no_window": self.no_window.get(key, 0),
                    "stuck": self.stuck.get(key, 0),
                }
            )

        payload = {"clients": clients}
        signature = json.dumps(payload, sort_keys=True)

        if signature == self._state_sig:
            return

        self._state_sig = signature
        payload["version"] = 1
        payload["updated"] = time.time()

        try:
            temporary = STATE_PATH + ".tmp"

            with open(temporary, "w", encoding="utf-8") as handle:
                json.dump(payload, handle, ensure_ascii=False)

            os.replace(temporary, STATE_PATH)

        except OSError:
            pass

    def _report_clients(self, players) -> None:
        """log ให้เห็นชัดว่า Guard รู้จักไคลเอนต์ตัวไหน (pid) อยู่"""
        found = tuple(sorted(players))

        if found == self._known_sig:
            return

        self._known_sig = found

        if found:

            self.say(
                f"watching {len(found)} Roblox client(s): "
                + ", ".join(f"pid {pid}" for pid in found)
            )

        else:

            self.say("no Roblox client running — waiting")

    def say(self, message: str):

        line = (
            f"{time.strftime('%H:%M:%S')}  {message}"
        )

        print(line, flush=True)

        try:
            with open(LOG_PATH, "a", encoding="utf-8") as f:
                f.write(line + "\n")

        except OSError:
            pass

    def _map_logs(self, players) -> dict:

        """Give every client its own log file; never share one between two pids."""

        listings = player_logs()

        candidates = []

        for pid in players:

            created = process_created(pid)

            if not created:

                continue

            started = (created / 10_000_000) - FILETIME_EPOCH_OFFSET

            for path, born in listings:

                gap = abs(born - started)

                if born < started - 20.0 or gap > 180.0:

                    continue

                candidates.append((gap, pid, path))

        candidates.sort()

        mapping = {}

        used_pids = set()

        used_paths = set()

        for gap, pid, path in candidates:

            if pid in used_pids or path in used_paths:

                continue

            mapping[pid] = path

            used_pids.add(pid)

            used_paths.add(path)

        return mapping

    def _forget_stuck(self, key) -> None:

        self.frames.pop(key, None)
        self.stuck.pop(key, None)
        self.join_cache.pop(key, None)

    def _join_state(self, key, path: str) -> str:

        cached = self.join_cache.get(key)
        now = time.monotonic()

        if cached and now - cached[1] < JOIN_STATE_SECONDS:
            return cached[0]

        state = log_state(path)
        self.join_cache[key] = (state, now)

        return state

    def _check_stuck(self, players, mapping) -> int:
        """ปิดจอที่ค้างอยู่หน้าจอ Join Error (ไม่ได้เขียน log) — ดูจากภาพหน้าต่าง

        เฉพาะจอที่ยังไม่เคยต่อเซิร์ฟเวอร์เกมได้ และภาพนิ่งมืดสนิทติดกันหลายรอบ
        (กล่อง error กลางจอ) เท่านั้น — จอที่กำลังเล่นหรือกำลังโหลดไม่ถูกแตะ
        """

        acted = 0
        candidates = []

        for pid in sorted(players):

            created = process_created(pid)

            if not created:
                continue

            key = (pid, created)

            if key in self.verdicts:
                continue        # กำลังถูกปิดเพราะ log บอกว่าเกมหลุดอยู่แล้ว

            if client_age(created) < STUCK_JOIN_GRACE:
                self._forget_stuck(key)
                continue

            if not mapping.get(pid):
                continue        # ไม่มี log = พิสูจน์ไม่ได้ว่ายังไม่เข้าเกม

            candidates.append((pid, key))

        if not candidates:
            return 0

        picked = []
        start = self.sample_cursor % len(candidates)

        for offset in range(
            min(STUCK_SAMPLES_PER_PASS, len(candidates))
        ):
            picked.append(candidates[(start + offset) % len(candidates)])

        self.sample_cursor = (start + len(picked)) % len(candidates)

        for pid, key in picked:

            path = mapping.get(pid, "")

            if self._join_state(key, path) != "unjoined":
                self._forget_stuck(key)
                continue

            look = window_look(pid)

            if not look:
                self._forget_stuck(key)
                continue

            dark, shades, pixels = look
            previous = self.frames.get(key)
            self.frames[key] = look

            # ภาพที่อ่านไม่ได้ (ดำแบนราบเฉดเดียว) ไม่ใช่หลักฐาน — ข้ามไป
            if shades < 2:
                self.stuck.pop(key, None)
                continue

            if dark < FLAT_SCREEN_DARK or shades > FLAT_SCREEN_SHADES:
                self.stuck.pop(key, None)
                continue

            motion = 99.0

            if previous and len(previous[2]) == len(pixels):
                motion = sum(
                    abs(a - b) for a, b in zip(previous[2], pixels)
                ) / len(pixels)

            if motion >= FLAT_SCREEN_MOTION:
                self.stuck.pop(key, None)
                continue

            looks = self.stuck.get(key, 0) + 1
            self.stuck[key] = looks

            if looks < STUCK_SCREEN_LOOKS:
                continue

            if self.opt.dry_run:
                self.say(
                    f"pid {pid}: would terminate stuck join screen"
                )
                acted += 1
                continue

            if close_client(pid):
                self.say(
                    f"pid {pid}: terminated stuck join screen"
                )
                self._forget_stuck(key)
                acted += 1
            else:
                self.say(
                    f"pid {pid}: close failed — retrying"
                )

        return acted

    def pass_once(self) -> int:

        acted = 0

        players = pids_named({PLAYER_EXE})
        alive = set(players)

        mapping = self._map_logs(players)

        self._report_clients(players)

        for key in list(self.verdicts):
            if key[0] not in alive:
                self.verdicts.pop(key, None)

        for key in list(self.no_window):
            if key[0] not in alive:
                self.no_window.pop(key, None)

        for key in list(self.frames):
            if key[0] not in alive:
                self._forget_stuck(key)

        for key in list(self.stuck):
            if key[0] not in alive:
                self._forget_stuck(key)

        # Check every Roblox client
        for pid in sorted(players):

            created = process_created(pid)

            if not created:
                continue

            key = (pid, created)
            age = client_age(created)

            verdict = self.verdicts.get(key)

            if verdict is None:

                path = mapping.get(pid, "")
                verdict = log_verdict(path) if path else ""

                if verdict:

                    self.verdicts[key] = verdict

                    self.say(
                        f"pid {pid}: disconnected ({verdict})"
                    )

            # Close on the spot, and keep retrying every pass until the pid is gone.
            if verdict:

                if self.opt.dry_run:

                    self.say(
                        f"pid {pid}: would terminate immediately"
                    )

                    acted += 1
                    continue

                if close_client(pid):

                    self.say(
                        f"pid {pid}: terminated immediately"
                    )

                    acted += 1
                    continue

                self.say(
                    f"pid {pid}: close failed — retrying"
                )

                continue

            # No window detection
            # Grace period is now 10 seconds.
            try:
                from ctypes import wintypes
                ctypes, wintypes = _win()
                user32 = ctypes.windll.user32

                found = []

                callback_type = ctypes.WINFUNCTYPE(
                    wintypes.BOOL,
                    wintypes.HWND,
                    wintypes.LPARAM
                )

                def visit(hwnd, _param):

                    owner = wintypes.DWORD()

                    user32.GetWindowThreadProcessId(
                        hwnd, ctypes.byref(owner)
                    )

                    if (
                        owner.value == pid
                        and user32.IsWindowVisible(hwnd)
                    ):
                        found.append(hwnd)

                    return True

                user32.EnumWindows(
                    callback_type(visit), 0
                )

                has_window = bool(found)

            except Exception:
                has_window = True

            if not has_window:

                if age < self.opt.grace:
                    continue

                looks = self.no_window.get(key, 0) + 1
                self.no_window[key] = looks

                if looks < NO_WINDOW_LOOKS:
                    continue

                if self.opt.dry_run:

                    self.say(
                        f"pid {pid}: would terminate leftover"
                    )

                    acted += 1
                    continue

                if close_client(pid):

                    self.say(
                        f"pid {pid}: terminated leftover"
                    )

                    acted += 1

                continue

            self.no_window.pop(key, None)

            if self.opt.verbose:
                self.say(
                    f"pid {pid}: kept — window open"
                )

        # จอที่ค้างอยู่หน้าจอ error โดยไม่มีอะไรใน log (Join Error 529)
        acted += self._check_stuck(players, mapping)

        # Crash handlers — ปิดให้หมด ไม่ให้เหลือแม้แต่ตัวเดียว
        acted += self._purge_crash_handlers()

        # Automatic RAM recovery
        available = get_available_ram_percent()

        if available < RAM_THRESHOLD:

            trimmed = 0

            for pid in sorted(players):

                if self.opt.dry_run:
                    trimmed += 1

                elif trim_working_set(pid):
                    trimmed += 1

            now = time.monotonic()

            if trimmed and now - self.last_ram_report >= 5:

                self.last_ram_report = now
                self.ram_low = True

                self.say(
                    f"LOW RAM {available:.1f}% — "
                    f"requested memory trim on "
                    f"{trimmed} Roblox client(s)"
                )

        elif self.ram_low:

            self.ram_low = False

            self.say(
                f"RAM recovered: {available:.1f}% available"
            )

        # FPS cap
        if (
            self.opt.fps
            and time.monotonic() - self.fps_at >= 600
        ):

            self.fps_at = time.monotonic()

            if not self.opt.dry_run:

                written = apply_fps_lock(self.opt.fps)

                if written:
                    self.say(
                        f"FPS cap {self.opt.fps}: "
                        f"{written} settings folder(s)"
                    )

        self._state_save(players, mapping)

        return acted

    def _purge_crash_handlers(self) -> int:
        """ตามเก็บ CrashHandler ทุกตัวจนหมด (ตัวใหม่ที่โผล่ระหว่างทางก็โดนด้วย)"""
        acted = 0

        for _attempt in range(6):

            pids = crash_handler_pids()

            if not pids:
                break

            for pid in sorted(pids):

                if self.opt.dry_run:

                    self.say(
                        f"pid {pid}: would terminate CrashHandler"
                    )

                    acted += 1
                    continue

                if close_client(pid):

                    self.say(
                        f"pid {pid}: terminated CrashHandler"
                    )

                    acted += 1

            if self.opt.dry_run:
                break

            time.sleep(0.15)

        left = crash_handler_pids()

        if left and not self.opt.dry_run:

            self.say(
                f"{len(left)} CrashHandler process(es) are respawning"
            )

        return acted


# ------------------------------------------------------------
# Arguments
# ------------------------------------------------------------

def parse_args(argv=None):

    parser = argparse.ArgumentParser(
        prog="CasX Guard",
        description="CasX Guard"
    )

    parser.add_argument(
        "--once",
        action="store_true"
    )

    parser.add_argument(
        "--interval",
        type=float,
        default=1.0
    )

    parser.add_argument(
        "--fps",
        type=int,
        default=15
    )

    parser.add_argument(
        "--grace",
        type=float,
        default=10.0
    )

    parser.add_argument(
        "--dry-run",
        action="store_true"
    )

    parser.add_argument(
        "--verbose",
        action="store_true"
    )

    parser.add_argument(
        "--parent-pid",
        type=int,
        default=0,
        help="exit when this process id is gone"
    )

    return parser.parse_args(argv)


def hide_console() -> None:

    """No window, ever: hide the console if this build happens to have one."""

    try:

        hwnd = ctypes.windll.kernel32.GetConsoleWindow()

        if hwnd:

            ctypes.windll.user32.ShowWindow(
                hwnd, 0
            )  # SW_HIDE

            ctypes.windll.kernel32.FreeConsole()

    except Exception:

        pass


def parent_alive(pid: int) -> bool:

    """True while the launcher that spawned us is still running."""

    if pid <= 0:

        return True

    try:

        handle = ctypes.windll.kernel32.OpenProcess(
            0x1000,  # PROCESS_QUERY_LIMITED_INFORMATION
            False,
            pid
        )

        if not handle:

            return False

        ctypes.windll.kernel32.CloseHandle(handle)

        return True

    except Exception:

        return True


def main(argv=None) -> int:

    options = parse_args(argv)

    if os.name != "nt":

        print(
            "CasX Guard runs on Windows only."
        )

        return 2

    hide_console()

    guard = Guard(options)

    guard.say(
        f"started (v{GUARD_VERSION}) — every {options.interval:g}s | "
        f"grace {options.grace:g}s | "
        f"RAM threshold {RAM_THRESHOLD:.0f}% | "
        f"FPS {options.fps}"
    )

    guard.report_restored()

    guard.say(f"pid records: {STATE_PATH}")

    if options.once:

        acted = guard.pass_once()

        print(f"done — {acted} action(s)")

        return 0

    try:

        while True:

            if not parent_alive(options.parent_pid):

                guard.say("launcher gone — guard exiting")

                return 0

            guard.pass_once()

            time.sleep(
                max(1.0, options.interval)
            )

    except KeyboardInterrupt:

        print("\nstopped")

        return 0


if __name__ == "__main__":
    sys.exit(main())