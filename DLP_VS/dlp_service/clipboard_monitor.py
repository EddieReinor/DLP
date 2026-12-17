import ctypes
import hashlib
import time
from ctypes import wintypes


CF_UNICODETEXT = 13
GMEM_MOVEABLE = 0x0002

user32 = ctypes.windll.user32
kernel32 = ctypes.windll.kernel32

user32.OpenClipboard.argtypes = [wintypes.HWND]
user32.OpenClipboard.restype = wintypes.BOOL
user32.CloseClipboard.argtypes = []
user32.CloseClipboard.restype = wintypes.BOOL
user32.EmptyClipboard.argtypes = []
user32.EmptyClipboard.restype = wintypes.BOOL
user32.GetClipboardData.argtypes = [wintypes.UINT]
user32.GetClipboardData.restype = wintypes.HANDLE
user32.SetClipboardData.argtypes = [wintypes.UINT, wintypes.HANDLE]
user32.SetClipboardData.restype = wintypes.HANDLE
user32.IsClipboardFormatAvailable.argtypes = [wintypes.UINT]
user32.IsClipboardFormatAvailable.restype = wintypes.BOOL
user32.GetClipboardSequenceNumber.argtypes = []
user32.GetClipboardSequenceNumber.restype = wintypes.DWORD

kernel32.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
kernel32.GlobalAlloc.restype = wintypes.HGLOBAL
kernel32.GlobalLock.argtypes = [wintypes.HGLOBAL]
kernel32.GlobalLock.restype = ctypes.c_void_p
kernel32.GlobalUnlock.argtypes = [wintypes.HGLOBAL]
kernel32.GlobalUnlock.restype = wintypes.BOOL


class ClipboardMonitor:
    def __init__(self, replace_on_violation: bool = False) -> None:
        self.replace_on_violation = replace_on_violation
        self._last_hash: str | None = None
        self._last_sequence: int | None = None

    def read_text_if_changed(self) -> str | None:
        sequence = user32.GetClipboardSequenceNumber()
        if self._last_sequence == sequence:
            return None

        text = self._read_clipboard_text()
        if not text:
            self._last_sequence = sequence
            return None

        digest = hashlib.sha256(text.encode("utf-8", errors="ignore")).hexdigest()
        if digest == self._last_hash:
            self._last_sequence = sequence
            return None

        self._last_sequence = sequence
        self._last_hash = digest
        return text

    def replace_text(self, text: str) -> None:
        if not self._open_clipboard():
            return

        try:
            user32.EmptyClipboard()
            data = text.encode("utf-16-le") + b"\x00\x00"
            handle = kernel32.GlobalAlloc(GMEM_MOVEABLE, len(data))
            locked = kernel32.GlobalLock(handle)
            if not locked:
                return
            ctypes.memmove(locked, data, len(data))
            kernel32.GlobalUnlock(handle)
            user32.SetClipboardData(CF_UNICODETEXT, handle)
            self._last_hash = hashlib.sha256(text.encode("utf-8", errors="ignore")).hexdigest()
            self._last_sequence = user32.GetClipboardSequenceNumber()
        finally:
            user32.CloseClipboard()

    def _read_clipboard_text(self) -> str | None:
        if not user32.IsClipboardFormatAvailable(CF_UNICODETEXT):
            return None

        if not self._open_clipboard():
            return None

        try:
            handle = user32.GetClipboardData(CF_UNICODETEXT)
            if not handle:
                return None
            locked = kernel32.GlobalLock(handle)
            if not locked:
                return None
            try:
                return ctypes.wstring_at(locked)
            finally:
                kernel32.GlobalUnlock(handle)
        finally:
            user32.CloseClipboard()

    def _open_clipboard(self) -> bool:
        for _ in range(5):
            if user32.OpenClipboard(None):
                return True
            time.sleep(0.05)
        return False
